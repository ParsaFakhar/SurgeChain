//! Slice 42: `relay`/`rotate` commit ordering — the Surge profile is
//! rewritten BEFORE state.json is saved (`commit_conf_then_state`).
//! Field failure 2026-12-28: `relay` saved the new relay first, the
//! rewrite then refused on an unterminated managed block, and the shim
//! restarted onto a relay the profile did not have — "not connecting at
//! all". A failed rewrite must leave BOTH state.json and the profile on
//! the old relay; a successful commit updates both.

use std::fs;

use surgechain::commands::commit_conf_then_state;
use surgechain::state::{self, State};
use surgechain::surge::{write_profile, ProfileParams, MARKER_CLOSE, MARKER_OPEN};
use tempfile::TempDir;

/// The same Python-shaped fixture as tests/state.rs (fake credentials).
const FIXTURE: &str = r#"{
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
    "ipv4": "176.125.235.72",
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

fn fixture_dir() -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("state.json"), FIXTURE).unwrap();
    d
}

/// Profile params matching the fixture's OLD relay (no-osl-wg-001).
fn params() -> ProfileParams {
    ProfileParams {
        relay_hostname: "no-osl-wg-001".into(),
        relay_ipv4: "176.125.235.72".into(),
        relay_tcp_port: 443,
        relay_public_key: "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=".into(),
        wg_private_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
        wg_self_ip: "10.69.122.190".into(),
        wg_self_ip_v6: "fc00:bbbb:bbbb:bb01::6:7abd".into(),
        wg_device_id: "dev-id-1".into(),
        nm_proxy_name: "NodeMaven-NO".into(),
        nm_username: "testuser-country-no-sid-abcdefghijklm".into(),
        nm_password: "testpass".into(),
        nm_country_label: "Norway".into(),
        ..Default::default()
    }
}

/// The in-memory state a `relay` switch builds before committing.
fn moved_relay(mut s: State, conf: Option<String>) -> State {
    s.relay.hostname = "nl-ams-wg-201".into();
    s.relay.location = "nl-ams".into();
    s.relay.ipv4 = "169.150.196.2".into();
    s.conf_path = conf;
    s
}

#[test]
fn a_failed_rewrite_leaves_state_and_profile_on_the_old_relay() {
    let d = fixture_dir();
    let conf = d.path().join("Test.conf");
    let bad = format!("[General]\n{MARKER_OPEN}\ndns-server = 10.64.0.1\n");
    fs::write(&conf, &bad).unwrap();
    let s = moved_relay(
        state::load(d.path()).unwrap(),
        Some(conf.to_str().unwrap().into()),
    );
    let err = commit_conf_then_state(d.path(), &s).unwrap_err();
    assert!(err.to_string().contains("unterminated"), "{err}");
    let on_disk = state::load(d.path()).unwrap();
    assert_eq!(on_disk.relay.hostname, "no-osl-wg-001");
    assert_eq!(on_disk.relay.ipv4, "176.125.235.72");
    assert_eq!(
        fs::read_to_string(&conf).unwrap(),
        bad,
        "the refused rewrite must not touch the profile"
    );
}

#[test]
fn a_successful_commit_updates_profile_and_state_together() {
    let d = fixture_dir();
    let conf = d.path().join("Test.conf");
    write_profile(&conf, &params()).unwrap();
    let s = moved_relay(
        state::load(d.path()).unwrap(),
        Some(conf.to_str().unwrap().into()),
    );
    commit_conf_then_state(d.path(), &s).unwrap();
    let text = fs::read_to_string(&conf).unwrap();
    assert!(text.contains("nl-ams-wg-201"));
    assert!(text.contains("169.150.196.2/32"));
    assert!(
        !text.contains("no-osl-wg-001"),
        "the old relay must be gone from the managed blocks"
    );
    let on_disk = state::load(d.path()).unwrap();
    assert_eq!(on_disk.relay.hostname, "nl-ams-wg-201");
    assert_eq!(on_disk.conf_path.as_deref(), conf.to_str());
}

#[test]
fn without_a_conf_path_the_commit_still_saves_state() {
    let d = fixture_dir();
    let s = moved_relay(state::load(d.path()).unwrap(), None);
    commit_conf_then_state(d.path(), &s).unwrap();
    assert_eq!(
        state::load(d.path()).unwrap().relay.hostname,
        "nl-ams-wg-201"
    );
}

#[test]
fn an_unterminated_block_with_a_clean_backup_recovers_and_commits() {
    let d = fixture_dir();
    let conf = d.path().join("Test.conf");
    write_profile(&conf, &params()).unwrap();
    let mut p2 = params();
    p2.relay_hostname = "no-osl-wg-002".into();
    write_profile(&conf, &p2).unwrap(); // a clean .bak now exists
    let live = fs::read_to_string(&conf).unwrap();
    fs::write(&conf, live.replacen(MARKER_CLOSE, "# <<< marker lost", 1)).unwrap();
    let s = moved_relay(
        state::load(d.path()).unwrap(),
        Some(conf.to_str().unwrap().into()),
    );
    commit_conf_then_state(d.path(), &s).unwrap();
    let text = fs::read_to_string(&conf).unwrap();
    assert!(text.contains("nl-ams-wg-201"));
    assert_eq!(count_markers(&text), 0, "blocks balanced after recovery");
    assert_eq!(
        state::load(d.path()).unwrap().relay.hostname,
        "nl-ams-wg-201"
    );
}

/// opens minus closes; 0 = balanced.
fn count_markers(text: &str) -> i64 {
    text.lines()
        .map(|l| {
            let t = l.trim();
            if t == MARKER_OPEN {
                1
            } else if t == MARKER_CLOSE {
                -1
            } else {
                0
            }
        })
        .sum()
}

// ── Slice 44: rotation (binary, OFFLINE) ────────────────────────────────────
//
// A dead explicit --api-proxy fails fast and is honored alone for the API
// fetch; the relay cache then answers, so no live API or NodeMaven traffic
// can happen. stdin is null: a prompt would be a bug, never a hang.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Two Oslo servers + one Bergen + one Gothenburg: enough to prove
/// same-location rotation, country widening and a country change.
const RELAYS_CACHE: &str = r#"{
  "wireguard": {"relays": [
    {"hostname": "no-osl-wg-001", "location": "no-osl", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.10",
     "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"},
    {"hostname": "no-osl-wg-002", "location": "no-osl", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.11",
     "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"},
    {"hostname": "no-bgo-wg-001", "location": "no-bgo", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.12",
     "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"},
    {"hostname": "se-got-wg-001", "location": "se-got", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.20",
     "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"}
  ]},
  "locations": {
    "no-osl": {"country": "Norway", "city": "Oslo"},
    "no-bgo": {"country": "Norway", "city": "Bergen"},
    "se-got": {"country": "Sweden", "city": "Gothenburg"}
  }
}"#;

/// Bind then drop: connecting to the port is a fast "connection refused".
fn dead_proxy() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    format!("http://127.0.0.1:{port}")
}

fn rotation_dir(state: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("state.json"), state).unwrap();
    fs::write(d.path().join("relays.json"), RELAYS_CACHE).unwrap();
    d
}

fn run_relay(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["relay", "--no-wg-check"];
    args.extend_from_slice(extra);
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .args(&args)
        .arg("--state-dir")
        .arg(dir)
        .arg("--api-proxy")
        .arg(dead_proxy())
        .env("HOME", dir.parent().unwrap())
        .env("SURGECHAIN_ALLOW_ROOT", "1")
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

#[test]
fn a_bare_relay_rotates_to_another_server_in_the_same_location() {
    let d = rotation_dir(FIXTURE);
    let out = run_relay(d.path(), &[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("cached relay list"), "{t}");
    let s = state::load(d.path()).unwrap();
    assert_eq!(s.relay.hostname, "no-osl-wg-002");
    assert_eq!(s.relay.location, "no-osl");
    assert_eq!(s.relay.ipv4, "192.0.2.11");
    // Rotating again returns to 001: the location has exactly two servers.
    let out = run_relay(d.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        state::load(d.path()).unwrap().relay.hostname,
        "no-osl-wg-001"
    );
}

#[test]
fn an_explicit_hostname_wins_even_when_it_is_the_current_server() {
    let d = rotation_dir(FIXTURE);
    let out = run_relay(d.path(), &["--mullvad-location", "no-osl-wg-001"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        state::load(d.path()).unwrap().relay.hostname,
        "no-osl-wg-001"
    );
}

#[test]
fn mullvad_location_changes_the_country() {
    let d = rotation_dir(FIXTURE);
    let out = run_relay(d.path(), &["--mullvad-location", "Sweden/Gothenburg"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let s = state::load(d.path()).unwrap();
    assert_eq!(s.relay.hostname, "se-got-wg-001");
    assert_eq!(s.relay.location, "se-got");
}

#[test]
fn a_single_relay_location_rotates_within_the_country() {
    let berg = FIXTURE
        .replace(
            "\"hostname\": \"no-osl-wg-001\"",
            "\"hostname\": \"no-bgo-wg-001\"",
        )
        .replace("\"location\": \"no-osl\"", "\"location\": \"no-bgo\"");
    let d = rotation_dir(&berg);
    let out = run_relay(d.path(), &[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("only active relay in no-bgo"), "{t}");
    let s = state::load(d.path()).unwrap();
    assert!(s.relay.hostname.starts_with("no-osl-wg-"), "{t}");
}

#[test]
fn without_a_cache_the_api_error_is_kept_and_state_untouched() {
    let d = fixture_dir(); // state.json only, no relays.json
    let out = run_relay(d.path(), &[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("app/v1/relays"), "{t}");
    assert_eq!(
        state::load(d.path()).unwrap().relay.hostname,
        "no-osl-wg-001"
    );
}
