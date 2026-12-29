//! `setup --dry-run` must be inert: no state, no service, no probe, no profile
//! write, and no real credentials in its output. Field report 2026-12-23: it
//! used to do all four and left a profile with placeholder keys behind.

use std::fs;
use std::process::Command;

use tempfile::TempDir;

const RELAYS: &str = r#"{
  "wireguard": {"relays": [
    {"hostname": "no-osl-wg-001", "location": "no-osl", "active": true,
     "weight": 100, "ipv4_addr_in": "192.0.2.10",
     "ipv6_addr_in": "2001:db8::10", "public_key": "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5"}
  ]},
  "locations": {"no-osl": {"country": "Norway", "city": "Oslo", "code": "no-osl"}}
}"#;

fn run(tmp: &TempDir, conf: &std::path::Path, cache: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("setup")
        .arg("--dry-run")
        .args(["--location", "UK", "--isp", "bt"])
        .args(["--mullvad-location", "Norway/Oslo"])
        .arg("--conf")
        .arg(conf)
        .arg("--state-dir")
        .arg(tmp.path().join("state"))
        .arg("--relay-cache")
        .arg(cache)
        .arg("--install-service")
        .env("HOME", tmp.path())
        // The test harness may itself run as root (containers/CI); the guard is
        // about real desktops, where a root-owned plist breaks launchd.
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain")
}

#[test]
fn dry_run_prints_a_sample_and_writes_nothing() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let original = "# hand-written profile\n[General]\nskip-proxy = 127.0.0.1\n";
    fs::write(&conf, original).unwrap();
    let cache = tmp.path().join("relays.json");
    fs::write(&cache, RELAYS).unwrap();

    let out = run(&tmp, &conf, &cache);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "exit {:?}\nstderr: {stderr}",
        out.status
    );

    // The sample goes to stdout, complete enough to read.
    for needle in [
        "[General]",
        "[Proxy]",
        "[WireGuard",
        "[Rule]",
        "NodeMaven-GB",
        // Slice 50: the leak guard is ON by default, even in a dry run.
        "udp-policy-not-supported-behaviour = REJECT",
        "hijack-dns = *:53",
        "encrypted-dns-server = https://8.8.8.8/dns-query",
        "encrypted-dns-follow-outbound-mode = true",
        "icmp-forwarding = false",
        "ipv6-vif = auto",
        "PROTOCOL,DOH,NodeMaven-GB",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in:\n{stdout}");
    }
    // The [Host] gate pin needs DNS: a dry run stays offline, so no pin.
    assert!(
        !stdout.contains("gate.nodemaven.com = "),
        "a dry run must not resolve/pin the gate:\n{stdout}"
    );
    // Placeholders only: a dry run must not mint a usable key or print creds.
    assert!(stdout.contains("your_proxy_username"), "{stdout}");
    assert!(
        stdout.contains("private-key = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        "expected the all-zero placeholder key, not a usable one:\n{stdout}"
    );

    // Nothing changed on disk.
    assert_eq!(
        fs::read_to_string(&conf).unwrap(),
        original,
        "profile rewritten"
    );
    assert!(!tmp.path().join("state").exists(), "state dir created");
    assert!(
        !tmp.path().join("Library/LaunchAgents").exists(),
        "a LaunchAgent was installed"
    );
    assert_eq!(
        fs::read_dir(tmp.path()).unwrap().count(),
        2,
        "extra files appeared"
    );
}

/// No `--relay-cache`, no credentials, no prompts: a dry run must work on a
/// network that blocks api.mullvad.net (field report 2026-12-23).
#[test]
fn dry_run_is_offline_without_a_relay_cache() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let out = Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("setup")
        .arg("--dry-run")
        .args(["--location", "UK", "--isp", "bt"])
        .arg("--conf")
        .arg(&conf)
        .arg("--state-dir")
        .arg(tmp.path().join("state"))
        .env("HOME", tmp.path())
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "exit {:?}\nstderr: {stderr}\nstdout: {stdout}",
        out.status
    );
    assert!(
        stdout.contains("placeholder relay"),
        "the placeholder notice is missing:\n{stdout}"
    );
    assert!(
        stdout.contains("192.0.2.10"),
        "the sample does not use the placeholder relay:\n{stdout}"
    );
    assert!(!conf.exists());
    assert!(!tmp.path().join("state").exists());
}

#[test]
fn dry_run_needs_no_credentials_and_no_network() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let cache = tmp.path().join("relays.json");
    fs::write(&cache, RELAYS).unwrap();
    let out = run(&tmp, &conf, &cache);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!conf.exists(), "--conf was created by a dry run");
}

/// Saved config is the point of `config init`: a remembered `dns_fallback`
/// must reach a bare `setup` (no --dns-fallback on the line) through
/// apply_config, and only [General] gets ", system". Opt-in: absent = off.
#[test]
fn saved_config_dns_fallback_reaches_a_bare_dry_run() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();

    let run_bare = || {
        Command::new(env!("CARGO_BIN_EXE_surgechain"))
            .arg("setup")
            .arg("--dry-run")
            .args(["--location", "UK", "--isp", "bt"])
            .args(["--mullvad-location", "Norway/Oslo"])
            .arg("--conf")
            .arg(&conf)
            .arg("--state-dir")
            .arg(&state)
            .env("HOME", tmp.path())
            .env("SURGECHAIN_ALLOW_ROOT", "1")
            .output()
            .expect("spawn surgechain")
    };

    // Remembered true -> a bare dry run renders ", system" in [General] only.
    fs::write(state.join("config.json"), br#"{"dns_fallback":true}"#).unwrap();
    let out = run_bare();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("dns-server = 10.64.0.1, system"),
        "{stdout}"
    );
    assert_eq!(stdout.matches(", system").count(), 1, "{stdout}");
    assert!(!state.join("state.json").exists(), "dry run wrote state");

    // Absent key -> default off, no ", system" anywhere.
    fs::write(state.join("config.json"), br#"{"location":"UK"}"#).unwrap();
    let out = run_bare();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!stdout.contains(", system"), "{stdout}");
}

/// Slice 50: `--no-leak-guard` restores the pre-leak-guard sample; the guard
/// is ON by default (the opposite polarity of --dns-fallback).
#[test]
fn dry_run_no_leak_guard_flag_restores_the_old_sample() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let cache = tmp.path().join("relays.json");
    fs::write(&cache, RELAYS).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .arg("setup")
        .arg("--dry-run")
        .arg("--no-leak-guard")
        .args(["--location", "UK", "--isp", "bt"])
        .args(["--mullvad-location", "Norway/Oslo"])
        .arg("--conf")
        .arg(&conf)
        .arg("--state-dir")
        .arg(tmp.path().join("state"))
        .arg("--relay-cache")
        .arg(&cache)
        .env("HOME", tmp.path())
        .env("SURGECHAIN_ALLOW_ROOT", "1")
        .output()
        .expect("spawn surgechain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for needle in [
        "udp-policy-not-supported-behaviour",
        "hijack-dns",
        "encrypted-dns-server",
        "encrypted-dns-follow-outbound-mode",
        "icmp-forwarding",
        "ipv6-vif",
        "PROTOCOL,DOH",
    ] {
        assert!(
            !stdout.contains(needle),
            "opt-out must drop {needle}:\n{stdout}"
        );
    }
    assert!(stdout.contains("dns-server = 10.64.0.1"), "{stdout}");
    assert!(stdout.contains("FINAL,Mullvad"), "{stdout}");
    assert!(!conf.exists(), "--conf was created by a dry run");
}

/// A remembered `leak_guard: false` (config init --no-leak-guard) must reach
/// a bare `setup` through apply_config; absent = the default ON guard.
#[test]
fn saved_config_leak_guard_false_reaches_a_bare_dry_run() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("Test.conf");
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();

    let run_bare = || {
        Command::new(env!("CARGO_BIN_EXE_surgechain"))
            .arg("setup")
            .arg("--dry-run")
            .args(["--location", "UK", "--isp", "bt"])
            .args(["--mullvad-location", "Norway/Oslo"])
            .arg("--conf")
            .arg(&conf)
            .arg("--state-dir")
            .arg(&state)
            .env("HOME", tmp.path())
            .env("SURGECHAIN_ALLOW_ROOT", "1")
            .output()
            .expect("spawn surgechain")
    };

    fs::write(state.join("config.json"), br#"{"leak_guard":false}"#).unwrap();
    let out = run_bare();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !stdout.contains("udp-policy-not-supported-behaviour"),
        "remembered opt-out ignored:\n{stdout}"
    );
    assert!(!stdout.contains("PROTOCOL,DOH"), "{stdout}");

    // Absent key -> default ON.
    fs::write(state.join("config.json"), br#"{"location":"UK"}"#).unwrap();
    let out = run_bare();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("udp-policy-not-supported-behaviour = REJECT"),
        "default guard missing:\n{stdout}"
    );
    assert!(stdout.contains("PROTOCOL,DOH,NodeMaven-GB"), "{stdout}");
    assert!(!state.join("state.json").exists(), "dry run wrote state");
}
