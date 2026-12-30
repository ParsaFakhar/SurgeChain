//! Slice 45: NodeMaven only through Mullvad (user demand 2026-12-28). While
//! the chain is up, the tool's own SOCKS5 checks ride a CONNECT forwarder
//! through Surge's 127.0.0.1:6152 listener (which exits via Mullvad); a
//! definitive gateway answer (Ok/Auth) is final; a transport failure or no
//! listener falls back to the DIRECT dial, labeled as the bootstrap path.
//!
//! Fully offline: a fake Surge CONNECT listener on 6152 and a fake SOCKS5
//! gateway. Every test takes PORT_LOCK — 6152 is a fixed port, so the tests
//! that bind it (and the ones that need it EMPTY) must not overlap.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use surgechain::commands::nm_check_routed_with_target;
use surgechain::nodemaven::CheckKind;
use tempfile::TempDir;

static PORT_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const BODY: &str =
    r#"{"ip":"203.0.113.7","country":"NO","region":"Oslo","city":"Oslo","org":"AS123 Example"}"#;

// ── fake SOCKS5 gateway (Accept / RejectAuth), counts connections ──────────

struct Socks {
    addr: SocketAddr,
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Socks {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_socks(reject_auth: bool) -> Socks {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (c2, s2) = (Arc::clone(&conns), Arc::clone(&stop));
    let handle = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    c2.fetch_add(1, Ordering::SeqCst);
                    std::thread::spawn(move || socks_conn(s, reject_auth));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Socks {
        addr,
        conns,
        stop,
        handle: Some(handle),
    }
}

fn socks_conn(mut s: TcpStream, reject_auth: bool) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut hdr = [0u8; 2];
    if s.read_exact(&mut hdr).is_err() || hdr[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if s.read_exact(&mut methods).is_err() {
        return;
    }
    if s.write_all(&[5, 2]).is_err() {
        return;
    }
    let mut ah = [0u8; 2];
    if s.read_exact(&mut ah).is_err() {
        return;
    }
    let mut u = vec![0u8; ah[1] as usize];
    if s.read_exact(&mut u).is_err() {
        return;
    }
    let mut pl = [0u8; 1];
    if s.read_exact(&mut pl).is_err() {
        return;
    }
    let mut p = vec![0u8; pl[0] as usize];
    if s.read_exact(&mut p).is_err() {
        return;
    }
    if reject_auth {
        let _ = s.write_all(&[1, 1]);
        return;
    }
    if s.write_all(&[1, 0]).is_err() {
        return;
    }
    let mut rh = [0u8; 4];
    if s.read_exact(&mut rh).is_err() {
        return;
    }
    match rh[3] {
        1 => {
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).is_err() {
                return;
            }
        }
        3 => {
            let mut l = [0u8; 1];
            if s.read_exact(&mut l).is_err() {
                return;
            }
            let mut b = vec![0u8; l[0] as usize];
            if s.read_exact(&mut b).is_err() {
                return;
            }
        }
        _ => return,
    }
    let mut pb = [0u8; 2];
    if s.read_exact(&mut pb).is_err() {
        return;
    }
    if rh[1] == 3 {
        // Slice 51: this gateway has no UDP relay — refuse the ASSOCIATE
        // the way NodeMaven does with the dashboard toggle OFF.
        let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        return;
    }
    if s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_err() {
        return;
    }
    // Plain HTTP through the tunnel. A TLS ClientHello (the production
    // https target) starts 0x16 0x03 — close at once so those tests fail
    // fast instead of waiting out the read timeout.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => return,
            Ok(_) => {
                head.push(b[0]);
                if head.len() == 1 && b[0] != b'G' {
                    return;
                }
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 8192 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        BODY.len(),
        BODY
    );
    let _ = s.write_all(resp.as_bytes());
}

// ── fake Surge: a CONNECT listener on the real 6152 port ───────────────────

struct Surge {
    heads: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Surge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_surge(refuse: bool) -> Surge {
    let listener = TcpListener::bind("127.0.0.1:6152").expect("bind 6152 (real Surge running?)");
    listener.set_nonblocking(true).unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (h2, s2) = (Arc::clone(&heads), Arc::clone(&stop));
    let handle = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    let h3 = Arc::clone(&h2);
                    std::thread::spawn(move || surge_conn(s, h3, refuse));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Surge {
        heads,
        stop,
        handle: Some(handle),
    }
}

fn surge_conn(mut s: TcpStream, heads: Arc<Mutex<Vec<String>>>, refuse: bool) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            // surge_listener() probes with connect+close and no bytes.
            Ok(0) => return,
            Ok(_) => {
                head.push(b[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 8192 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    heads.lock().unwrap().push(head.clone());
    if refuse {
        let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let Some(target) = head.split_whitespace().nth(1) else {
        return;
    };
    let Ok(mut up) = TcpStream::connect(target) else {
        let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = s.set_read_timeout(None);
    let (Ok(mut c2), Ok(mut u2)) = (s.try_clone(), up.try_clone()) else {
        return;
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut u2);
        let _ = u2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut up, &mut s);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn routed(socks: &Socks) -> surgechain::nodemaven::CheckResult {
    nm_check_routed_with_target(
        "nm-user",
        "pw",
        "127.0.0.1",
        socks.addr.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
    )
}

// ── the routing decisions ───────────────────────────────────────────────────

#[test]
fn with_surge_up_the_check_rides_the_connect_forwarder() {
    let _g = lock();
    let socks = spawn_socks(false);
    let surge = spawn_surge(false);
    let res = routed(&socks);
    assert!(res.ok, "{:?}", res.detail);
    assert_eq!(res.ip.as_deref(), Some("203.0.113.7"));
    let heads = surge.heads.lock().unwrap();
    assert!(
        heads
            .iter()
            .any(|h| h.starts_with(&format!("CONNECT 127.0.0.1:{} ", socks.addr.port()))),
        "the SOCKS5 bytes must ride CONNECT through Surge: {heads:?}"
    );
    assert_eq!(socks.conns.load(Ordering::SeqCst), 1);
}

#[test]
fn an_auth_refusal_through_the_tunnel_is_final_no_direct_retry() {
    let _g = lock();
    let socks = spawn_socks(true);
    let surge = spawn_surge(false);
    let res = routed(&socks);
    assert!(!res.ok);
    assert_eq!(res.kind, CheckKind::Auth);
    // Exactly one gateway connection: the definitive answer was not
    // "confirmed" by a second, direct dial.
    assert_eq!(socks.conns.load(Ordering::SeqCst), 1);
    assert!(!surge.heads.lock().unwrap().is_empty());
}

#[test]
fn a_transport_failure_through_the_tunnel_falls_back_to_direct() {
    let _g = lock();
    let socks = spawn_socks(false);
    let surge = spawn_surge(true); // 502 to every CONNECT
    let res = routed(&socks);
    assert!(
        res.ok,
        "the direct bootstrap dial must still work: {:?}",
        res.detail
    );
    assert_eq!(res.ip.as_deref(), Some("203.0.113.7"));
    assert!(
        !surge.heads.lock().unwrap().is_empty(),
        "Surge was tried first"
    );
    assert_eq!(socks.conns.load(Ordering::SeqCst), 1);
}

#[test]
fn without_a_surge_listener_the_check_dials_directly() {
    let _g = lock();
    let socks = spawn_socks(false);
    let res = routed(&socks);
    assert!(res.ok, "{:?}", res.detail);
    assert_eq!(socks.conns.load(Ordering::SeqCst), 1);
}

// ── end-to-end through the real binary (labels + wiring) ───────────────────
//
// The production target is https://ipinfo.io/json; the fake gateway speaks
// plain HTTP, so the check itself FAILS (fast — the gateway closes on the
// TLS ClientHello). What these tests pin is the routing: which listener was
// dialed, in what order, and how it is labeled.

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
    "host": "127.0.0.1",
    "port": __NM_PORT__,
    "proxy_name": "NodeMaven-NO"
  },
  "process_rule": null,
  "conf_path": null
}"#;

fn run_verify(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_surgechain"))
        .args(["verify", "--no-wg-check"])
        .arg("--state-dir")
        .arg(dir)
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

fn state_dir(tmp: &TempDir, nm_port: u16) -> std::path::PathBuf {
    let dir = tmp.path().join("state");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("state.json"),
        STATE.replace("__NM_PORT__", &nm_port.to_string()),
    )
    .unwrap();
    dir
}

#[test]
fn verify_tries_surge_first_and_labels_the_direct_fallback() {
    let _g = lock();
    let socks = spawn_socks(false);
    let surge = spawn_surge(false);
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, socks.addr.port());
    let out = run_verify(&dir);
    let t = text(&out);
    assert!(
        t.contains("[3/4] NodeMaven credentials (through Mullvad when Surge is up)"),
        "{t}"
    );
    assert!(t.contains("[4/4] UDP relay (the WebRTC path)"), "{t}");
    assert!(
        t.contains("route: UDP ASSOCIATE through Surge (127.0.0.1:6152)"),
        "{t}"
    );
    // The fake gateway refuses UDP ASSOCIATE (rep 0x07): a definitive
    // answer is final — the dashboard-toggle guidance must appear.
    assert!(t.contains("Enable UDP support"), "{t}");
    assert!(
        t.contains("route: NodeMaven through Surge (127.0.0.1:6152)"),
        "{t}"
    );
    assert!(t.contains("retrying directly (bootstrap path)"), "{t}");
    // Surge's listener WAS up (its tunnel route failed), so the fallback is
    // labeled as such — not "no usable Surge listener" (slice 55c).
    assert!(
        t.contains("route: direct to NodeMaven (Surge's listener answered but its tunnel route"),
        "{t}"
    );
    let heads = surge.heads.lock().unwrap();
    assert!(
        heads
            .iter()
            .any(|h| h.starts_with(&format!("CONNECT 127.0.0.1:{} ", socks.addr.port()))),
        "{heads:?}"
    );
}

#[test]
fn verify_without_surge_labels_the_dial_as_the_bootstrap_path() {
    let _g = lock();
    let socks = spawn_socks(false);
    let tmp = TempDir::new().unwrap();
    let dir = state_dir(&tmp, socks.addr.port());
    let out = run_verify(&dir);
    let t = text(&out);
    assert!(
        t.contains("route: direct to NodeMaven (bootstrap path — no usable Surge listener)"),
        "{t}"
    );
    assert!(!t.contains("through Surge (127.0.0.1:6152)"), "{t}");
    // Two TCP dials: the [3/4] credential check and the [4/4] UDP ASSOCIATE
    // control connection (the fake gateway refuses it, rep 0x07).
    assert_eq!(socks.conns.load(Ordering::SeqCst), 2);
    assert!(t.contains("[4/4] UDP relay (the WebRTC path)"), "{t}");
    assert!(t.contains("Enable UDP support"), "{t}");
}
