//! A failed `setup` must self-heal the shim when a previous state.json exists
//! (slice 24a; field report 2026-12-24: the API timed out and the user had to
//! run `service install` by hand). The self-heal must never mask the original
//! error, and a FIRST-run failure (no state.json) must install nothing.
//!
//! macOS safety: with a valid state.json, `service::ensure` would bootstrap a
//! real LaunchAgent on the dev machine. These tests therefore either hold no
//! state.json (ensure is a no-op) or remove HOME so ensure fails at
//! `plist_path()` before touching launchd — exercising the warn-and-continue
//! path instead. The real macOS self-heal is HANDOFF/TEST_PLAN.md.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

/// A valid Python-shaped state.json with obviously fake credentials
/// (same fixture as tests/state.rs).
const STATE: &str = r#"{
  "version": "1.0.0",
  "created": "2026-01-01T00:00:00.000+00:00",
  "mullvad_account": "1234567890123456",
  "wireguard": {
    "private_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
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
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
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

/// `setup` fails deterministically and offline here: a corrupt config.json is
/// rejected before any DNS, prompt or API call.
fn setup(home: Option<&Path>, state_dir: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_surgechain"));
    cmd.arg("setup")
        .arg("--state-dir")
        .arg(state_dir)
        // The harness may run as root (containers/CI); the guard is for real
        // desktops, where a root-owned plist breaks launchd.
        .env("SURGECHAIN_ALLOW_ROOT", "1");
    match home {
        Some(h) => {
            cmd.env("HOME", h);
        }
        None => {
            cmd.env_remove("HOME");
        }
    }
    cmd.output().expect("spawn surgechain setup")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_first_run_failure_keeps_its_error_and_installs_nothing() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("state");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("config.json"), "{ not json").unwrap();

    let out = setup(Some(tmp.path()), &dir);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let t = text(&out);
    assert!(t.contains("is not valid"), "original error lost:\n{t}");
    assert!(!dir.join("state.json").exists(), "state.json appeared");
    // ensure() must stay a no-op without a previous state: a first-run
    // failure may not install a LaunchAgent (also true on macOS).
    assert!(
        !tmp.path().join("Library/LaunchAgents").exists(),
        "a LaunchAgent was installed without state.json:\n{t}"
    );
}

#[test]
fn a_failure_with_state_keeps_the_original_error_when_self_heal_cannot_run() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("state");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("state.json"), STATE).unwrap();
    fs::write(dir.join("config.json"), "{ not json").unwrap();
    let before = fs::read(dir.join("state.json")).unwrap();

    // No HOME: on macOS ensure() cannot locate the plist and must fail softly
    // (a warning), never replacing the config error; on Linux it is a no-op.
    let out = setup(None, &dir);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let t = text(&out);
    assert!(t.contains("is not valid"), "original error lost:\n{t}");
    assert_eq!(
        fs::read(dir.join("state.json")).unwrap(),
        before,
        "state.json was rewritten by a failed setup"
    );
    #[cfg(target_os = "macos")]
    assert!(
        t.contains("service self-heal after the failed setup"),
        "ensure was not attempted on the failure path:\n{t}"
    );
}
