//! Persisted state — `state.json`, field-compatible with the Python script.
//!
//! Python wrote the file non-atomically and chmod'ed it *after* the write
//! (audit A5): a crash mid-write corrupts the state, and there is a window
//! where the WireGuard private key is readable by other users. Here the
//! state directory is 0700 and the file is created 0600, then atomically
//! replaced (`util::fs::write_atomic`). Field names and nesting match the
//! Python `build_state` output exactly, so an existing `state.json` loads
//! unchanged and `show` output stays familiar.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::nodemaven::{Location, Transport, UsernameOptions};
use crate::util::fs::{ensure_private_dir, read_text, write_atomic, MODE_SECRET};
use crate::{Error, Result};

/// Refuse implausibly large state files (a real one is ~2 KiB).
const MAX_STATE: u64 = 1024 * 1024;

/// WireGuard section: keys are base64, IPs are bare addresses (no prefix).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct WireGuardState {
    pub private_key: String,
    pub public_key: String,
    pub self_ip: String,
    pub self_ip_v6: String,
    pub dns: String,
    pub mtu: u16,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
}

impl std::fmt::Debug for WireGuardState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardState")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("self_ip", &self.self_ip)
            .field("self_ip_v6", &self.self_ip_v6)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Relay section. `ipv6` may be null (Python `relay.get("ipv6_addr_in")`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayState {
    pub hostname: String,
    pub location: String,
    pub ipv4: String,
    pub ipv6: Option<String>,
    pub public_key: String,
    pub tcp_port: u16,
}

/// Bridge (udp2tcp shim) section. `idle_reconnect` is seconds, 0 = never.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeState {
    pub listen_host: String,
    pub listen_port: u16,
    pub tcp_ports: Vec<u16>,
    pub idle_reconnect: f64,
}

/// NodeMaven section. `location` keeps the Python dict shape
/// (country/region/city/raw) via `nodemaven::Location`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeMavenState {
    pub base_user: String,
    pub password: String,
    pub username: String,
    pub sid: String,
    pub location: Location,
    pub location_label: String,
    pub host: String,
    pub port: u16,
    pub proxy_name: String,
    /// [Host] pin: A records for `host`, resolved at setup (slice 50).
    /// Absent in older files -> empty (no pin; a new setup re-resolves).
    #[serde(default)]
    pub host_ips: Vec<String>,
    /// Sticky-session template parsed from a full `--proxy` string (slice
    /// 57). `rotate` keeps these and only swaps the sid. None in older files
    /// -> rotate falls back to the invocation's flags (pre-57 behavior).
    #[serde(default)]
    pub options: Option<UsernameOptions>,
    /// Proxy protocol the gate port speaks (slice 57): socks5 (1080) or http
    /// (8080, Multilogin). Absent in older files -> socks5.
    #[serde(default)]
    pub transport: Transport,
}

impl std::fmt::Debug for NodeMavenState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeMavenState")
            .field("base_user", &"<redacted>")
            .field("password", &"<redacted>")
            .field("username", &self.username)
            .field("sid", &self.sid)
            .field("location", &self.location)
            .field("location_label", &self.location_label)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("proxy_name", &self.proxy_name)
            .field("host_ips", &self.host_ips)
            .field("transport", &self.transport)
            .field("options", &self.options)
            .finish()
    }
}

/// The whole `state.json`. Field order matches Python's dict literal so a
/// re-serialized file diffs cleanly against the original.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub version: String,
    pub created: String,
    pub mullvad_account: Option<String>,
    pub wireguard: WireGuardState,
    pub relay: RelayState,
    pub bridge: BridgeState,
    pub nodemaven: NodeMavenState,
    pub process_rule: Option<String>,
    pub conf_path: Option<String>,
    /// `setup --dns-fallback`: [General] dns-server gets ", system" appended.
    /// Opt-in; rotate/relay keep it. Absent in older files -> false.
    #[serde(default)]
    pub dns_fallback: bool,
    /// Leak guard (slice 50): DNS + WebRTC UDP ride the residential exit.
    /// Default ON; `setup --no-leak-guard` persists false and rotate/relay
    /// keep it. Absent in older files -> true (the fix applies on the next
    /// profile render).
    #[serde(default = "leak_guard_default")]
    pub leak_guard: bool,
}

fn leak_guard_default() -> bool {
    true
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("version", &self.version)
            .field("created", &self.created)
            .field(
                "mullvad_account",
                &self.mullvad_account.as_ref().map(|_| "<redacted>"),
            )
            .field("wireguard", &self.wireguard)
            .field("relay", &self.relay)
            .field("bridge", &self.bridge)
            .field("nodemaven", &self.nodemaven)
            .field("process_rule", &self.process_rule)
            .field("conf_path", &self.conf_path)
            .field("dns_fallback", &self.dns_fallback)
            .field("leak_guard", &self.leak_guard)
            .finish()
    }
}

impl State {
    /// Copy with the secrets masked, exactly like Python `cmd_show` without
    /// `--secrets`. The account is masked only when present.
    pub fn redacted_clone(&self) -> State {
        let mut s = self.clone();
        s.wireguard.private_key = "…redacted (use --secrets)".to_string();
        s.nodemaven.password = "…redacted".to_string();
        if s.mullvad_account.is_some() {
            s.mullvad_account = Some("…redacted".to_string());
        }
        s
    }
}

pub fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

/// `~` / `~/...` expansion (Python `Path.expanduser`). Without HOME the path
/// is returned unchanged rather than guessing.
pub fn expand_tilde(path: &str) -> PathBuf {
    expand_tilde_with_home(path, std::env::var("HOME").ok().as_deref())
}

/// Pure core of [`expand_tilde`], testable without touching the environment.
pub fn expand_tilde_with_home(path: &str, home: Option<&str>) -> PathBuf {
    match home {
        Some(home) if path == "~" => PathBuf::from(home),
        Some(home) => match path.strip_prefix("~/") {
            Some(rest) => Path::new(home).join(rest),
            None => PathBuf::from(path),
        },
        None => PathBuf::from(path),
    }
}

/// Load `state.json`. Missing file -> the Python "run setup first" hint;
/// corrupt JSON -> a user error naming the path (never the file contents).
pub fn load(dir: &Path) -> Result<State> {
    let p = state_path(dir);
    if !p.exists() {
        return Err(Error::user(format!(
            "no state at {} — run `setup` first",
            p.display()
        )));
    }
    let text = read_text(&p, MAX_STATE)?;
    serde_json::from_str(&text)
        .map_err(|e| Error::user(format!("corrupt state at {}: {e}", p.display())))
}

/// Create the 0700 state dir and atomically replace `state.json` at 0600.
/// Replaces Python's write-then-chmod (A5): the secret is never on disk with
/// wider permissions, not even briefly, and a crash leaves the old file.
pub fn save(dir: &Path, state: &State) -> Result<()> {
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
    let json = to_json(state)?;
    write_atomic(&state_path(dir), json.as_bytes(), MODE_SECRET)
}

/// Pretty JSON (2-space indent, like Python `json.dumps(indent=2)`).
pub fn to_json(state: &State) -> Result<String> {
    serde_json::to_string_pretty(state).map_err(|e| Error::with_source("serializing state", e))
}
