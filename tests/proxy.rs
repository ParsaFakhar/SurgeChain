//! Slice 57: full `--proxy host:port:user:pass` input — the parsed username
//! template survives `rotate` (only the sid swaps), the transport is detected
//! from the port, and a dry-run setup renders the HTTP policy for Multilogin.
//! Offline: rotate uses --no-proxy-check and a null conf_path; setup is a dry
//! run (no network, placeholder keys).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use surgechain::nodemaven::{self, Transport};
use tempfile::TempDir;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_surgechain"));
    c.env("SURGECHAIN_ALLOW_ROOT", "1").stdin(Stdio::null());
    c
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// A full state with a sticky HTTP template (zip + speed + norotate) and a
/// null conf_path so rotate saves state without touching a profile.
const STATE_HTTP: &str = r#"{
  "version": "2.3.0",
  "created": "2026-12-30T00:00:00.000+00:00",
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
    "username": "testuser-country-gb-zip-DH4-sid-07bb3137f91a4-filter-medium-speed-fast-norotate-true",
    "sid": "07bb3137f91a4",
    "location": {"country": "gb", "region": null, "city": null, "raw": "GB"},
    "location_label": "GB",
    "host": "gate.nodemaven.com",
    "port": 8080,
    "proxy_name": "NodeMaven-GB",
    "host_ips": [],
    "options": {
      "sid": "07bb3137f91a4",
      "isp": null,
      "zip": "DH4",
      "filter": "medium",
      "speed_fast": true,
      "mobile": false,
      "ipv4_only": false,
      "ttl": null,
      "norotate": true,
      "rotating": false
    },
    "transport": "http"
  },
  "process_rule": null,
  "conf_path": null,
  "dns_fallback": false,
  "leak_guard": true
}"#;

fn state_dir(tmp: &TempDir, json: &str) -> std::path::PathBuf {
    let dir = tmp.path().join("state");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("state.json"), json).unwrap();
    dir
}

fn read_state(dir: &Path) -> serde_json::Value {
    let s = std::fs::read_to_string(dir.join("state.json")).unwrap();
    serde_json::from_str(&s).unwrap()
}

#[test]
fn rotate_keeps_the_pasted_template_and_swaps_only_the_sid() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, STATE_HTTP);
    let out = bin()
        .args(["rotate", "--no-proxy-check"])
        .arg("--state-dir")
        .arg(&dir)
        .env("HOME", tmp.path())
        .output()
        .expect("spawn rotate");
    assert!(out.status.success(), "{}", text(&out));
    let s = read_state(&dir);
    let nm = &s["nodemaven"];
    let sid = nm["sid"].as_str().unwrap();
    assert_ne!(sid, "07bb3137f91a4", "rotate must mint a new sid");
    let user = nm["username"].as_str().unwrap();
    assert!(user.contains(&format!("-sid-{sid}")), "{user}");
    assert!(user.contains("-country-gb-"), "{user}");
    assert!(user.contains("-zip-DH4-"), "zip targeting kept: {user}");
    assert!(user.contains("-speed-fast-"), "speed kept: {user}");
    assert!(user.ends_with("-norotate-true"), "norotate kept: {user}");
    assert_eq!(nm["transport"], "http", "transport kept");
    assert_eq!(nm["options"]["zip"], "DH4");
    assert_eq!(nm["options"]["norotate"], true);
    assert_eq!(nm["options"]["sid"], sid);
}

#[test]
fn rotate_with_an_explicit_sid_pins_that_session() {
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, STATE_HTTP);
    let out = bin()
        .args(["rotate", "--no-proxy-check", "--sid", "zzzzzzzzzzzzz"])
        .arg("--state-dir")
        .arg(&dir)
        .env("HOME", tmp.path())
        .output()
        .expect("spawn rotate");
    assert!(out.status.success(), "{}", text(&out));
    let s = read_state(&dir);
    assert_eq!(s["nodemaven"]["sid"], "zzzzzzzzzzzzz");
    assert!(s["nodemaven"]["username"]
        .as_str()
        .unwrap()
        .contains("-sid-zzzzzzzzzzzzz-"));
    assert!(s["nodemaven"]["username"]
        .as_str()
        .unwrap()
        .ends_with("-norotate-true"));
}

#[test]
fn setup_dry_run_with_a_full_http_proxy_renders_the_http_policy() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("state");
    let out = bin()
        .args(["setup", "--dry-run"])
        .arg("--proxy")
        .arg(
            "gate.nodemaven.com:8080:testuser-country-gb-zip-DH4-\
             sid-07bb3137f91a4-speed-fast-norotate-true:testpass",
        )
        .arg("--state-dir")
        .arg(&dir)
        .env("HOME", tmp.path())
        .output()
        .expect("spawn setup --dry-run");
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    // HTTP policy (no udp-relay on the http type), port 8080, full username.
    assert!(
        t.contains("NodeMaven-GB = http, gate.nodemaven.com, 8080"),
        "{t}"
    );
    assert!(t.contains("-zip-DH4-"), "{t}");
    assert!(t.contains("-norotate-true"), "{t}");
    // Thunderbird rides alongside Chrome (slice 56).
    assert!(t.contains("/Applications/Thunderbird.app/"), "{t}");
    // A dry run writes nothing.
    assert!(
        !dir.join("state.json").exists(),
        "dry run must not save state"
    );
}

/// A minimal HTTP forward proxy: for a plain-HTTP target reqwest sends an
/// absolute-URI GET with Proxy-Authorization; answer the ipinfo JSON.
fn spawn_http_proxy(body: &'static str) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            loop {
                if s.read_exact(&mut b).is_err() {
                    return;
                }
                head.push(b[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&head).to_string();
            assert!(head.starts_with("GET http://"), "{head}");
            assert!(
                head.to_ascii_lowercase()
                    .contains("proxy-authorization: basic "),
                "HTTP proxy auth header missing: {head}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (addr, h)
}

#[test]
fn http_transport_credential_check_sends_proxy_authorization() {
    let body = r#"{"ip":"203.0.113.9","country":"GB","region":"England","city":"Lewes","org":"AS2856 BT"}"#;
    let (addr, h) = spawn_http_proxy(body);
    let res = nodemaven::check_with_target_transport(
        "user-country-gb",
        "pw",
        "127.0.0.1",
        addr.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
        Transport::Http,
    );
    assert!(res.ok, "{:?}", res.detail);
    assert_eq!(res.ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(res.kind, nodemaven::CheckKind::Ok);
    h.join().unwrap();
}
