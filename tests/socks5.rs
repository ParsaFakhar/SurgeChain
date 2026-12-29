//! SOCKS5 protocol tests: a fake local SOCKS5 server driven through the real
//! reqwest connector (the same path `nodemaven::check` uses in production).
//! Covers username/password auth, auth rejection, CONNECT rejection, method
//! negotiation failure, and credential scrubbing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use surgechain::nodemaven;

#[derive(Clone, Copy, PartialEq)]
enum Behavior {
    Accept,
    RejectAuth,
    RejectConnect,
    NoMethod,
}

#[derive(Default)]
struct Report {
    user: String,
    pass: String,
    target: String,
    port: u16,
}

fn spawn_server(
    behavior: Behavior,
    body: &'static str,
) -> (SocketAddr, std::thread::JoinHandle<Report>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut rep = Report::default();

        // Greeting: [ver, nmethods, methods...]
        let mut hdr = [0u8; 2];
        s.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 5, "SOCKS version");
        let mut methods = vec![0u8; hdr[1] as usize];
        s.read_exact(&mut methods).unwrap();
        if behavior == Behavior::NoMethod {
            s.write_all(&[5, 0xFF]).unwrap();
            return rep;
        }
        assert!(
            methods.contains(&2),
            "client must offer username/password auth"
        );
        s.write_all(&[5, 2]).unwrap();

        // Username/password subnegotiation: [01, ulen, u, plen, p]
        let mut ah = [0u8; 2];
        s.read_exact(&mut ah).unwrap();
        assert_eq!(ah[0], 1);
        let mut u = vec![0u8; ah[1] as usize];
        s.read_exact(&mut u).unwrap();
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).unwrap();
        let mut p = vec![0u8; pl[0] as usize];
        s.read_exact(&mut p).unwrap();
        rep.user = String::from_utf8(u).unwrap();
        rep.pass = String::from_utf8(p).unwrap();
        if behavior == Behavior::RejectAuth {
            s.write_all(&[1, 1]).unwrap();
            return rep;
        }
        s.write_all(&[1, 0]).unwrap();

        // CONNECT: [05, 01, 00, atyp, addr, port]
        let mut rh = [0u8; 4];
        s.read_exact(&mut rh).unwrap();
        assert_eq!(&rh[..3], &[5, 1, 0]);
        rep.target = match rh[3] {
            1 => {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).unwrap();
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
            }
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).unwrap();
                let mut b = vec![0u8; l[0] as usize];
                s.read_exact(&mut b).unwrap();
                String::from_utf8(b).unwrap()
            }
            4 => {
                let mut b = [0u8; 16];
                s.read_exact(&mut b).unwrap();
                format!("{:?}", b)
            }
            t => panic!("bad atyp {t}"),
        };
        let mut pb = [0u8; 2];
        s.read_exact(&mut pb).unwrap();
        rep.port = u16::from_be_bytes(pb);
        if behavior == Behavior::RejectConnect {
            s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap(); // host unreachable
            return rep;
        }
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();

        // Plain HTTP through the tunnel: read the request head, answer JSON.
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            s.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("GET /json "), "{head}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(resp.as_bytes()).unwrap();
        rep
    });
    (addr, h)
}

fn check(addr: SocketAddr, user: &str, pass: &str) -> nodemaven::CheckResult {
    nodemaven::check_with_target(
        user,
        pass,
        "127.0.0.1",
        addr.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
    )
}

const BODY: &str =
    r#"{"ip":"203.0.113.7","country":"NO","region":"Oslo","city":"Oslo","org":"AS123 Example"}"#;

#[test]
fn auth_and_connect_succeed_and_the_egress_ip_is_reported() {
    let (addr, h) = spawn_server(Behavior::Accept, BODY);
    let res = check(addr, "nm-user", "sup3r-secret-pass");
    let rep = h.join().unwrap();
    assert_eq!(rep.user, "nm-user");
    assert_eq!(rep.pass, "sup3r-secret-pass");
    assert_eq!(rep.target, "ipinfo.io");
    assert_eq!(rep.port, 80);
    assert!(res.ok, "{:?}", res.detail);
    assert_eq!(res.ip.as_deref(), Some("203.0.113.7"));
    let d = res.detail.unwrap();
    assert!(
        d.contains("NO") && d.contains("Oslo") && d.contains("AS123 Example"),
        "{d}"
    );
}

#[test]
fn rejected_auth_fails_without_leaking_the_password() {
    let (addr, h) = spawn_server(Behavior::RejectAuth, BODY);
    let res = check(addr, "nm-user", "sup3r-secret-pass");
    let rep = h.join().unwrap();
    assert_eq!(rep.user, "nm-user");
    assert!(!res.ok);
    let d = res.detail.expect("a detail message");
    assert!(!d.contains("sup3r-secret-pass"), "password leaked: {d}");
}

#[test]
fn refused_connect_reports_no_inventory() {
    let (addr, h) = spawn_server(Behavior::RejectConnect, BODY);
    let res = check(addr, "nm-user", "pw");
    let rep = h.join().unwrap();
    assert_eq!(rep.target, "ipinfo.io");
    assert!(!res.ok);
    assert!(res.detail.is_some());
}

#[test]
fn no_acceptable_auth_method_fails() {
    let (addr, h) = spawn_server(Behavior::NoMethod, BODY);
    let res = check(addr, "nm-user", "pw");
    let _ = h.join().unwrap();
    assert!(!res.ok);
    assert!(res.detail.is_some());
}

// ── slice 45: the same SOCKS5 conversation riding a CONNECT forwarder ──────
//
// The production chain for the tool's own probes: reqwest (socks5h) →
// net::ConnectForwarder → HTTP CONNECT through Surge's 6152 listener →
// Mullvad → NodeMaven. Here a fake CONNECT proxy stands in for Surge and
// pipes to the fake SOCKS5 server above, fully offline.

/// A fake HTTP CONNECT proxy: records the CONNECT head, then either pipes
/// to `target` (200) or refuses (502). Returns the head it saw.
fn spawn_connect_proxy(
    target: SocketAddr,
    ok: bool,
) -> (SocketAddr, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            client.read_exact(&mut b).unwrap();
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(head.len() < 8192, "CONNECT head never ends");
        }
        let head = String::from_utf8(head).unwrap();
        if !ok {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            return head;
        }
        let mut up = std::net::TcpStream::connect(target).unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        client.set_read_timeout(None).unwrap();
        let mut client2 = client.try_clone().unwrap();
        let mut up2 = up.try_clone().unwrap();
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut client2, &mut up2);
            let _ = up2.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut up, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
        head
    });
    (addr, h)
}

#[test]
fn socks5_rides_the_connect_forwarder_through_a_proxy() {
    let (socks, sh) = spawn_server(Behavior::Accept, BODY);
    let (proxy, ph) = spawn_connect_proxy(socks, true);
    let fwd =
        surgechain::net::ConnectForwarder::spawn(proxy, &format!("127.0.0.1:{}", socks.port()))
            .unwrap();
    let res = nodemaven::check_with_target(
        "nm-user",
        "sup3r-secret-pass",
        "127.0.0.1",
        fwd.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
    );
    let head = ph.join().unwrap();
    let rep = sh.join().unwrap();
    assert!(
        head.starts_with(&format!("CONNECT 127.0.0.1:{} ", socks.port())),
        "the forwarder must CONNECT to the fixed target: {head}"
    );
    assert!(res.ok, "{:?}", res.detail);
    assert_eq!(res.ip.as_deref(), Some("203.0.113.7"));
    assert_eq!(rep.user, "nm-user");
    assert_eq!(rep.pass, "sup3r-secret-pass");
    assert_eq!(rep.target, "ipinfo.io");
}

#[test]
fn a_refused_connect_is_a_transport_failure_not_a_fake_tunnel() {
    let (proxy, ph) = spawn_connect_proxy("127.0.0.1:1".parse().unwrap(), false);
    let fwd = surgechain::net::ConnectForwarder::spawn(proxy, "192.0.2.1:1080").unwrap();
    let res = nodemaven::check_with_target(
        "nm-user",
        "sup3r-secret-pass",
        "127.0.0.1",
        fwd.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
    );
    let head = ph.join().unwrap();
    assert!(head.starts_with("CONNECT 192.0.2.1:1080 "), "{head}");
    assert!(!res.ok, "a 502 CONNECT must not read as success");
    let d = res.detail.expect("a detail message");
    assert!(!d.contains("sup3r-secret-pass"), "password leaked: {d}");
}

#[test]
fn a_dead_connect_proxy_fails_quickly_with_a_detail() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let fwd = surgechain::net::ConnectForwarder::spawn(dead, "gate.example:1080").unwrap();
    let started = std::time::Instant::now();
    let res = nodemaven::check_with_target(
        "u",
        "p",
        "127.0.0.1",
        fwd.port(),
        Duration::from_secs(5),
        "http://ipinfo.io/json",
    );
    assert!(!res.ok);
    assert!(res.detail.is_some());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "a dead upstream must fail fast: {:?}",
        started.elapsed()
    );
}

#[test]
fn a_dead_proxy_port_fails_quickly_with_a_detail() {
    // Bind then drop: the port is (almost certainly) closed now.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let res = nodemaven::check_with_target(
        "u",
        "p",
        "127.0.0.1",
        addr.port(),
        Duration::from_secs(3),
        "http://ipinfo.io/json",
    );
    assert!(!res.ok);
    assert!(res.detail.is_some());
}
