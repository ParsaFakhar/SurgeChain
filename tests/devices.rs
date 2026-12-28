//! Slice 43: `devices`/`evict`/`locations` use the account setup saved and
//! the API routes this machine already knows. Field report 2026-12-28:
//! `devices` prompted for the account number although setup had stored it,
//! then dialed api.mullvad.net DIRECTLY and died (Connection refused)
//! although setup had just worked through NodeMaven.
//!
//! Every test here is OFFLINE and deterministic: an explicit --api-proxy
//! pointing at a dead local port fails fast, and an explicit proxy is
//! honored ALONE (no fallback), so no live API or NodeMaven traffic can
//! happen. stdin is null so a prompt would be a bug, never a hang.

use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

/// The same Python-shaped fixture as tests/relay.rs (fake credentials).
const STATE: &str = r#"{
  "version": "1.0.0",
  "created": "2026-01-01T00:00:00.000+00:00",
  "mullvad_account": "1234567890123456",
  "wireguard": {
    "private_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
    "self_ip": "10.69.122.190",
    "self_ip_v6": "fc00:bbbb:bbbb:bb01::6:7abd",
    "dns": "10.64.0.1",
    "mtu": 1280,
    "device_id": "dev-id-1",
    "device_name": "surgechain"
  },
  "relay": {
    "hostname": "no-osl-wg-001",
    "location": "no-osl",
    "ipv4": "192.0.2.10",
    "ipv6": null,
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
    "tcp_port": 443
  },
  "bridge": {
    "listen_host": "127.0.0.1",
    "listen_port": 51820,
    "tcp_ports": [443, 80, 5001],
    "idle_reconnect": 0.0
  },
  "nodemaven": {
    "base_user": "testuser",
    "password": "testpass",
    "username": "testuser-country-no-sid-abcdefghijklm",
    "sid": "abcdefghijklm",
    "location": {"country": "no", "region": null, "city": null, "raw": "Norway"},
    "location_label": "Norway",
    "host": "gate.nodemaven.com",
    "port": 1080,
    "proxy_name": "NodeMaven-NO"
  },
  "process_rule": null,
  "conf_path": null
}"#;

/// One active relay + its location, the smallest list `locations` can print.
const RELAYS: &str = r#"{
  "wireguard": {"relays": [
    {"hostname": "no-osl-wg-001", "location": "no-osl", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.10",
     "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"}
  ]},
  "locations": {"no-osl": {"country": "Norway", "city": "Oslo"}}
}"#;

/// Bind then drop: the port is (almost certainly) closed now, so connecting
/// to it is a fast, deterministic "connection refused" (tests/socks5.rs).
fn dead_proxy() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    format!("http://127.0.0.1:{port}")
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .args(args)
        .arg("--state-dir")
        .arg(dir)
        .arg("--api-proxy")
        .arg(dead_proxy())
        .env("HOME", dir.parent().unwrap())
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        // The harness may inherit a terminal; a prompt must never be able
        // to hang the suite, and reaching one is itself the bug under test.
        .stdin(Stdio::null())
        .output()
        .expect("spawn surgechain")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn state_dir(tmp: &TempDir, state: Option<&str>) -> std::path::PathBuf {
    let dir = tmp.path().join("state");
    fs::create_dir_all(&dir).unwrap();
    if let Some(s) = state {
        fs::write(dir.join("state.json"), s).unwrap();
    }
    dir
}

/// The account came from state.json (no prompt, no "required" error) and the
/// explicit proxy was honored ALONE: the auth request went to the dead proxy
/// and failed there, with no NodeMaven/Surge fallback around it.
fn assert_used_saved_account(t: &str) {
    assert!(
        !t.contains("Mullvad account number (16 digits)"),
        "prompted although the account is saved:\n{t}"
    );
    assert!(
        !t.contains("Mullvad account required"),
        "saved account was not found:\n{t}"
    );
    assert!(
        t.contains("auth/v1/token"),
        "no authenticated request was attempted (account not loaded?):\n{t}"
    );
    assert!(
        !t.contains("retrying the API through NodeMaven"),
        "an explicit --api-proxy must be honored alone:\n{t}"
    );
}

#[test]
fn devices_uses_the_saved_account_and_the_explicit_proxy_alone() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, Some(STATE));
    let out = run(&dir, &["devices"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_used_saved_account(&text(&out));
}

#[test]
fn devices_falls_back_to_the_config_account() {
    let tmp = TempDir::new().unwrap();
    let no_account = STATE.replace(
        "\"mullvad_account\": \"1234567890123456\"",
        "\"mullvad_account\": null",
    );
    let dir = state_dir(&tmp, Some(&no_account));
    fs::write(
        dir.join("config.json"),
        r#"{"mullvad_account": "1234567890123456"}"#,
    )
    .unwrap();
    let out = run(&dir, &["devices"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_used_saved_account(&text(&out));
}

#[test]
fn devices_without_any_account_names_the_flag_instead_of_hanging() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, None);
    let out = run(&dir, &["devices"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("Mullvad account required"), "{t}");
    assert!(!t.contains("Mullvad account number (16 digits)"), "{t}");
}

#[test]
fn evict_uses_the_saved_account_too() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, Some(STATE));
    let out = run(&dir, &["evict", "--device-id", "dev-id-1", "--yes"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_used_saved_account(&text(&out));
}

#[test]
fn locations_answers_from_the_cache_when_the_explicit_proxy_is_down() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, Some(STATE));
    fs::write(dir.join("relays.json"), RELAYS).unwrap();
    let out = run(&dir, &["locations"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("cached relay list"), "{t}");
    assert!(t.contains("Norway/Oslo"), "{t}");
    assert!(t.contains("1 relays"), "{t}");
}

#[test]
fn locations_without_a_cache_keeps_the_api_error() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, Some(STATE));
    let out = run(&dir, &["locations"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("app/v1/relays"), "{t}");
}
