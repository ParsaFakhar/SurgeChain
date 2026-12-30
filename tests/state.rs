//! State persistence: Python field-name parity, atomic 0600 writes, 0700
//! dir, redaction, and error handling. Runs on Linux/macOS (unix modes).

use std::fs;
use std::path::Path;

use surgechain::state::{self, State};
use tempfile::TempDir;

/// A Python-shaped `state.json` with obviously fake credentials.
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

fn load_fixture() -> State {
    state::load(fixture_dir().path()).unwrap()
}

#[test]
fn python_state_loads_and_round_trips() {
    let s = load_fixture();
    assert_eq!(s.version, "1.0.0");
    assert_eq!(s.mullvad_account.as_deref(), Some("1234567890123456"));
    assert_eq!(s.wireguard.self_ip, "10.69.122.190");
    assert_eq!(s.wireguard.mtu, 1280);
    assert_eq!(s.relay.tcp_port, 443);
    assert_eq!(s.relay.ipv6, None);
    assert_eq!(s.bridge.tcp_ports, vec![443, 80, 5001]);
    assert_eq!(s.nodemaven.location.country, "no");
    assert_eq!(s.nodemaven.location.city, None);
    assert_eq!(s.nodemaven.location.raw, "Norway");
    assert_eq!(s.process_rule, None);

    // Save + reload must be lossless, and every Python key name must survive.
    let out = TempDir::new().unwrap();
    state::save(out.path(), &s).unwrap();
    let text = fs::read_to_string(out.path().join("state.json")).unwrap();
    for key in [
        "\"version\"",
        "\"created\"",
        "\"mullvad_account\"",
        "\"wireguard\"",
        "\"private_key\"",
        "\"public_key\"",
        "\"self_ip\"",
        "\"self_ip_v6\"",
        "\"dns\"",
        "\"mtu\"",
        "\"device_id\"",
        "\"device_name\"",
        "\"relay\"",
        "\"hostname\"",
        "\"location\"",
        "\"ipv4\"",
        "\"ipv6\"",
        "\"tcp_port\"",
        "\"bridge\"",
        "\"listen_host\"",
        "\"listen_port\"",
        "\"tcp_ports\"",
        "\"idle_reconnect\"",
        "\"nodemaven\"",
        "\"base_user\"",
        "\"password\"",
        "\"username\"",
        "\"sid\"",
        "\"country\"",
        "\"region\"",
        "\"city\"",
        "\"raw\"",
        "\"location_label\"",
        "\"host\"",
        "\"port\"",
        "\"proxy_name\"",
        "\"process_rule\"",
        "\"conf_path\"",
    ] {
        assert!(text.contains(key), "missing key {key}");
    }
    assert_eq!(state::load(out.path()).unwrap(), s);
}

/// Old `state.json` files have no `dns_fallback` key: they must load (false),
/// and the flag must survive save/load so rotate/relay keep it.
#[test]
fn dns_fallback_defaults_false_and_round_trips() {
    let mut s = load_fixture();
    assert!(!s.dns_fallback, "fixture predates the key");
    s.dns_fallback = true;
    let out = TempDir::new().unwrap();
    state::save(out.path(), &s).unwrap();
    let text = fs::read_to_string(out.path().join("state.json")).unwrap();
    assert!(text.contains("\"dns_fallback\": true"), "{text}");
    assert!(state::load(out.path()).unwrap().dns_fallback);
}

/// Old `state.json` files have no `leak_guard` key: they must load with the
/// guard ON (the fix applies on the next profile render), and an explicit
/// opt-out must survive save/load so rotate/relay keep it.
#[test]
fn leak_guard_defaults_true_and_round_trips() {
    let mut s = load_fixture();
    assert!(s.leak_guard, "fixture predates the key; guard defaults ON");
    s.leak_guard = false;
    let out = TempDir::new().unwrap();
    state::save(out.path(), &s).unwrap();
    let text = fs::read_to_string(out.path().join("state.json")).unwrap();
    assert!(text.contains("\"leak_guard\": false"), "{text}");
    assert!(!state::load(out.path()).unwrap().leak_guard);
}

/// Old files have no `host_ips`: empty (no pin). A setup-resolved pin must
/// survive save/load so rotate/relay keep it.
#[test]
fn host_ips_default_empty_and_round_trip() {
    let mut s = load_fixture();
    assert!(s.nodemaven.host_ips.is_empty(), "fixture predates the key");
    s.nodemaven.host_ips = vec!["203.0.113.7".into(), "203.0.113.8".into()];
    let out = TempDir::new().unwrap();
    state::save(out.path(), &s).unwrap();
    let back = state::load(out.path()).unwrap();
    assert_eq!(back.nodemaven.host_ips, s.nodemaven.host_ips);
}

#[test]
fn options_and_transport_default_for_old_files_and_round_trip() {
    let mut s = load_fixture();
    // The fixture predates slice 57: no template, SOCKS5 by default.
    assert!(
        s.nodemaven.options.is_none(),
        "fixture predates the template"
    );
    assert_eq!(
        s.nodemaven.transport,
        surgechain::nodemaven::Transport::Socks5
    );
    s.nodemaven.transport = surgechain::nodemaven::Transport::Http;
    s.nodemaven.options = Some(surgechain::nodemaven::UsernameOptions {
        zip: Some("DH4".into()),
        norotate: true,
        ..Default::default()
    });
    let out = TempDir::new().unwrap();
    state::save(out.path(), &s).unwrap();
    let back = state::load(out.path()).unwrap();
    assert_eq!(
        back.nodemaven.transport,
        surgechain::nodemaven::Transport::Http
    );
    assert_eq!(
        back.nodemaven.options.as_ref().unwrap().zip.as_deref(),
        Some("DH4")
    );
    assert!(back.nodemaven.options.as_ref().unwrap().norotate);
}

#[test]
fn missing_state_points_at_setup() {
    let d = TempDir::new().unwrap();
    let e = state::load(d.path()).unwrap_err();
    assert!(e.is_user_error(), "{e}");
    assert!(e.to_string().contains("run `setup` first"), "{e}");
}

#[test]
fn corrupt_state_is_a_user_error_naming_the_path() {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("state.json"), "{oops").unwrap();
    let e = state::load(d.path()).unwrap_err();
    assert!(e.is_user_error(), "{e}");
    let msg = e.to_string();
    assert!(msg.contains("corrupt state"), "{msg}");
    assert!(msg.contains("state.json"), "{msg}");
}

#[test]
fn missing_required_field_is_a_user_error() {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("state.json"), r#"{"version": "1.0.0"}"#).unwrap();
    let e = state::load(d.path()).unwrap_err();
    assert!(e.is_user_error(), "{e}");
}

#[cfg(unix)]
#[test]
fn save_creates_0600_file_and_0700_dir() {
    use std::os::unix::fs::PermissionsExt;
    let s = load_fixture();
    let d = TempDir::new().unwrap();
    let sub = d.path().join("nested/state");
    state::save(&sub, &s).unwrap();
    let fmode = fs::metadata(sub.join("state.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(fmode & 0o777, 0o600, "{fmode:o}");
    let dmode = fs::metadata(&sub).unwrap().permissions().mode();
    assert_eq!(dmode & 0o777, 0o700, "{dmode:o}");
}

#[cfg(unix)]
#[test]
fn save_tightens_a_wide_existing_file() {
    use std::os::unix::fs::PermissionsExt;
    let s = load_fixture();
    let d = TempDir::new().unwrap();
    let p = d.path().join("state.json");
    fs::write(&p, "{}").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    state::save(d.path(), &s).unwrap();
    let mode = fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
}

#[test]
fn save_leaves_no_temp_files_behind() {
    let s = load_fixture();
    let d = TempDir::new().unwrap();
    state::save(d.path(), &s).unwrap();
    let names: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["state.json".to_string()], "{names:?}");
}

#[test]
fn debug_never_leaks_secrets() {
    let s = load_fixture();
    let dbg = format!("{s:?}");
    assert!(
        !dbg.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        "{dbg}"
    );
    assert!(!dbg.contains("testpass"), "{dbg}");
    assert!(!dbg.contains("1234567890123456"), "{dbg}");
    // base_user is redacted as a field; the username embeds it and is shown
    // verbatim, exactly like Python's log()/cmd_show output.
    assert!(dbg.contains("base_user: \"<redacted>\""), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
}

#[test]
fn redacted_clone_masks_like_python_show() {
    let s = load_fixture();
    let r = s.redacted_clone();
    let json = state::to_json(&r).unwrap();
    assert!(
        !json.contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        "{json}"
    );
    assert!(!json.contains("testpass"), "{json}");
    assert!(!json.contains("1234567890123456"), "{json}");
    assert!(json.contains("…redacted (use --secrets)"), "{json}");
    assert!(json.contains("…redacted"), "{json}");
    // The original is untouched.
    assert_eq!(
        s.wireguard.private_key,
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    );
    assert_eq!(s.nodemaven.password, "testpass");
}

#[test]
fn expand_tilde_matches_python_expanduser() {
    let home = Some("/home/u");
    assert_eq!(
        state::expand_tilde_with_home("~/x/y", home),
        Path::new("/home/u/x/y")
    );
    assert_eq!(
        state::expand_tilde_with_home("~", home),
        Path::new("/home/u")
    );
    assert_eq!(
        state::expand_tilde_with_home("/abs/path", home),
        Path::new("/abs/path")
    );
    assert_eq!(
        state::expand_tilde_with_home("rel/path", home),
        Path::new("rel/path")
    );
    // No HOME: literal, no panic.
    assert_eq!(state::expand_tilde_with_home("~/x", None), Path::new("~/x"));
}
