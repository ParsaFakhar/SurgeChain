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
