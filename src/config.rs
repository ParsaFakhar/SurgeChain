//! Persistent defaults: `~/.surgechain/config.json`.
//!
//! Why this exists (field report, 2026-12-23): `setup` needs six or seven flags
//! (account, proxy user, proxy password, location, isp, Mullvad location,
//! profile path). Retyping them is error-prone - a mistyped address was what
//! produced the `0x01` rejection - and the password ends up in shell history.
//! They are stored once here and every command falls back to them:
//!
//! CLI flag or environment variable, then this file, then an interactive
//! prompt.
//!
//! The file lives inside the 0700 state dir, is written atomically at 0600, and
//! is never part of the repository (PROTOCOL: no credentials in a tracked file).
//! `surgechain config show` masks the password; `--secrets` reveals it on a
//! terminal only.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::util::fs::{ensure_private_dir, mode_of, read_text, write_atomic};
use crate::{Error, Result};

/// A config file bigger than this is not ours.
const MAX_CONFIG: u64 = 64 * 1024;
/// Same mode `state.json` uses: the password is in here.
const MODE_SECRET: u32 = 0o600;

/// Everything `setup` accepts that is worth remembering. All fields optional:
/// an absent field falls through to the flag, then to the prompt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mullvad_account: Option<String>,
    /// NodeMaven *Proxy Username* (already folded, no `-country-...` suffix).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nm_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nm_pass: Option<String>,
    /// Residential location, e.g. `UK`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Carrier filter, e.g. `bt`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    /// Mullvad exit, e.g. `Norway/Oslo`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mullvad_location: Option<String>,
    /// Surge profile to merge into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conf: Option<String>,
    /// Shim TCP ports, `443,80,5001`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ports: Option<String>,
    /// Surge policy name (default: `NodeMaven-<CC>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_name: Option<String>,
    /// Install/start the LaunchAgent on every `setup`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_service: Option<bool>,
    /// Remember `setup --dns-fallback` ([General] dns-server ", system").
    /// Opt-in, so absent/false means off (unlike install_service).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_fallback: Option<bool>,
    /// Remember the leak-guard choice: false = `setup --no-leak-guard`,
    /// true = an explicit re-enable. Absent = the default ON leak guard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leak_guard: Option<bool>,
}

/// `~/.surgechain/config.json` (the state dir is already expanded).
pub fn file(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

/// Missing file -> `None` (not an error: the file is optional). A file we
/// cannot parse names its own path, never its contents.
pub fn load(dir: &Path) -> Result<Option<Config>> {
    let p = file(dir);
    if !p.exists() {
        return Ok(None);
    }
    let text = read_text(&p, MAX_CONFIG)?;
    match serde_json::from_str::<Config>(&text) {
        Ok(c) => Ok(Some(c)),
        Err(e) => Err(Error::user(format!(
            "config at {} is not valid: {e} — fix it, or delete it and run \
             `surgechain config init` again",
            p.display()
        ))),
    }
}

/// Load-or-empty: the callers that treat the file as optional sugar.
pub fn load_or_default(dir: &Path) -> Config {
    load(dir).ok().flatten().unwrap_or_default()
}

/// Write the 0700 dir and a 0600 `config.json` atomically. Returns the path.
pub fn save(dir: &Path, cfg: &Config) -> Result<PathBuf> {
    ensure_private_dir(dir).map_err(|e| {
        Error::with_source(
            format!(
                "creating state dir {} (a previous `sudo` run may own it - \
                 `surgechain doctor` reports it)",
                dir.display()
            ),
            e,
        )
    })?;
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| Error::with_source("serializing config", e))?;
    let p = file(dir);
    write_atomic(&p, format!("{json}\n").as_bytes(), MODE_SECRET)?;
    Ok(p)
}

/// The password replaced by a fixed marker, everything else intact: what
/// `config show` prints and what any log line may echo.
pub fn masked(cfg: &Config) -> Config {
    let mut c = cfg.clone();
    if c.nm_pass.is_some() {
        c.nm_pass = Some("***".into());
    }
    c
}

/// `true` when group/other can read the file (a leftover `sudo` run, or an
/// editor/umask accident). `doctor` reports it.
pub fn is_world_readable(path: &Path) -> bool {
    match mode_of(path) {
        Some(m) => m & 0o077 != 0,
        None => false,
    }
}

/// Delete the file, if there is one. Returns whether something was removed.
pub fn clear(dir: &Path) -> Result<bool> {
    let p = file(dir);
    if !p.exists() {
        return Ok(false);
    }
    std::fs::remove_file(&p)
        .map_err(|e| Error::with_source(format!("removing {}", p.display()), e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            mullvad_account: Some("1234567890123456".into()),
            nm_user: Some("name_domain_com".into()),
            nm_pass: Some("hunter2".into()),
            location: Some("UK".into()),
            isp: Some("bt".into()),
            mullvad_location: Some("Norway/Oslo".into()),
            conf: Some("~/Test.conf".into()),
            tcp_ports: Some("443,80,5001".into()),
            proxy_name: None,
            install_service: Some(true),
            dns_fallback: None,
            leak_guard: None,
        }
    }

    #[test]
    fn round_trips_through_disk_at_0600() {
        let dir = std::env::temp_dir().join(format!(
            "surgechain-cfg-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let p = save(&dir, &sample()).unwrap();
        let back = load(&dir).unwrap().unwrap();
        assert_eq!(back, sample());
        assert_eq!(mode_of(&p).map(|m| m & 0o777), Some(0o600));
        assert!(!is_world_readable(&p));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `dns_fallback` is opt-in: a saved `true` must survive save/load so a
    /// bare `setup` keeps it, and `None` must not write the key at all.
    #[test]
    fn dns_fallback_round_trips_and_none_is_omitted() {
        let dir = std::env::temp_dir().join(format!(
            "surgechain-cfg-dns-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = sample();
        c.dns_fallback = Some(true);
        save(&dir, &c).unwrap();
        let text = std::fs::read_to_string(file(&dir)).unwrap();
        assert!(text.contains("\"dns_fallback\": true"), "{text}");
        assert_eq!(load(&dir).unwrap().unwrap().dns_fallback, Some(true));

        // None -> the key is absent (opt-in default off, forward-compatible).
        c.dns_fallback = None;
        save(&dir, &c).unwrap();
        let text = std::fs::read_to_string(file(&dir)).unwrap();
        assert!(!text.contains("dns_fallback"), "{text}");
        assert_eq!(load(&dir).unwrap().unwrap().dns_fallback, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `leak_guard` is default-ON: only an explicit choice is written, and
    /// a remembered `false` must survive save/load so a bare `setup` keeps
    /// the opt-out.
    #[test]
    fn leak_guard_round_trips_and_none_is_omitted() {
        let dir = std::env::temp_dir().join(format!(
            "surgechain-cfg-guard-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = sample();
        c.leak_guard = Some(false);
        save(&dir, &c).unwrap();
        let text = std::fs::read_to_string(file(&dir)).unwrap();
        assert!(text.contains("\"leak_guard\": false"), "{text}");
        assert_eq!(load(&dir).unwrap().unwrap().leak_guard, Some(false));

        c.leak_guard = None;
        save(&dir, &c).unwrap();
        let text = std::fs::read_to_string(file(&dir)).unwrap();
        assert!(!text.contains("leak_guard"), "{text}");
        assert_eq!(load(&dir).unwrap().unwrap().leak_guard, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_none_not_an_error() {
        let dir = std::env::temp_dir().join("surgechain-cfg-does-not-exist-xyz");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load(&dir).unwrap().is_none());
        assert_eq!(load_or_default(&dir), Config::default());
    }

    #[test]
    fn unknown_keys_and_partial_files_are_tolerated() {
        let dir =
            std::env::temp_dir().join(format!("surgechain-cfg-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(file(&dir), br#"{"location":"UK","future_key":1}"#).unwrap();
        let c = load(&dir).unwrap().unwrap();
        assert_eq!(c.location.as_deref(), Some("UK"));
        assert_eq!(c.nm_user, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn masking_hides_only_the_password() {
        let m = masked(&sample());
        assert_eq!(m.nm_pass.as_deref(), Some("***"));
        assert_eq!(m.nm_user, sample().nm_user);
        let text = serde_json::to_string(&m).unwrap();
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn clear_reports_whether_it_removed_anything() {
        let dir = std::env::temp_dir().join(format!("surgechain-cfg-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!clear(&dir).unwrap());
        save(&dir, &Config::default()).unwrap();
        assert!(clear(&dir).unwrap());
        assert!(!clear(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
