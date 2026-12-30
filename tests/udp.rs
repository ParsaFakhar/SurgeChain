//! Slice 51: offline integration tests for the UDP-relay probe — a fake
//! SOCKS5 gateway (TCP control) plus a fake UDP relay that answers the
//! whoami queries. No real network, no NodeMaven, no Surge.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use surgechain::net::udp::{self, UdpKind, UdpResult};

const EXIT: &str = "203.0.113.9";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Requires RFC 1929 user/pass (u/p).
    Auth,
    /// Picks the no-auth method.
    NoAuth,
    /// UDP ASSOCIATE refused with rep 0x07 (command not supported).
    Refused,
    /// Rejects the user/pass pair.
    RejectAuth,
    /// Accepts none of the offered methods (0xFF).
    NoMethod,
    /// ASSOCIATE accepted, but the relay never answers.
    SilentUdp,
    /// ASSOCIATE accepted with BND port 0 (no usable endpoint).
    BadBnd,
    /// ASSOCIATE accepted with BND.ADDR 0.0.0.0 ("same host as the TCP
    /// connection") — the caller must know the real gateway address.
    UnspecifiedBnd,
    /// The relay ignores TXT queries; only the OpenDNS A fallback answers.
    TxtSilent,
}

struct Gateway {
    tcp: SocketAddr,
    stop: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn spawn(mode: Mode) -> Gateway {
    let tcp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp_l.set_nonblocking(true).unwrap();
    let tcp = tcp_l.local_addr().unwrap();
    let udp_s = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_s
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let udp = udp_s.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let s2 = Arc::clone(&stop);
    let h1 = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            match tcp_l.accept() {
                Ok((s, _)) => {
                    let s3 = Arc::clone(&s2);
                    std::thread::spawn(move || tcp_conn(s, mode, udp, s3));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let s2 = Arc::clone(&stop);
    let h2 = std::thread::spawn(move || {
        let mut buf = [0u8; 65535];
        while !s2.load(Ordering::Relaxed) {
            match udp_s.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if mode == Mode::SilentUdp {
                        continue;
                    }
                    if let Some(resp) = craft_response(&buf[..n], mode) {
                        let _ = udp_s.send_to(&resp, from);
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    });

    Gateway {
        tcp,
        stop,
        handles: vec![h1, h2],
    }
}

fn tcp_conn(mut s: TcpStream, mode: Mode, udp: SocketAddr, stop: Arc<AtomicBool>) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut hdr = [0u8; 2];
    if s.read_exact(&mut hdr).is_err() || hdr[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if s.read_exact(&mut methods).is_err() {
        return;
    }
    if mode == Mode::NoMethod {
        let _ = s.write_all(&[5, 0xFF]);
        return;
    }
    if matches!(mode, Mode::Auth | Mode::RejectAuth) {
        if !methods.contains(&2) {
            let _ = s.write_all(&[5, 0xFF]);
            return;
        }
        let _ = s.write_all(&[5, 2]);
        let mut ah = [0u8; 2];
        if s.read_exact(&mut ah).is_err() || ah[0] != 1 {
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
        if mode == Mode::RejectAuth || u != b"u" || p != b"p" {
            let _ = s.write_all(&[1, 1]);
            return;
        }
        let _ = s.write_all(&[1, 0]);
    } else {
        let _ = s.write_all(&[5, 0]);
    }
    let mut rh = [0u8; 4];
    if s.read_exact(&mut rh).is_err() {
        return;
    }
    match rh[3] {
        1 => {
            let mut b = [0u8; 6];
            if s.read_exact(&mut b).is_err() {
                return;
            }
        }
        4 => {
            let mut b = [0u8; 18];
            if s.read_exact(&mut b).is_err() {
                return;
            }
        }
        3 => {
            let mut l = [0u8; 1];
            if s.read_exact(&mut l).is_err() {
                return;
            }
            let mut b = vec![0u8; l[0] as usize + 2];
            if s.read_exact(&mut b).is_err() {
                return;
            }
        }
        _ => return,
    }
    if rh[1] != 3 {
        return; // this gateway only speaks UDP ASSOCIATE
    }
    let reply: Vec<u8> = match mode {
        Mode::Refused => vec![5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
        Mode::BadBnd => vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        Mode::UnspecifiedBnd => {
            let mut r = vec![5, 0, 0, 1, 0, 0, 0, 0];
            r.extend_from_slice(&udp.port().to_be_bytes());
            r
        }
        _ => {
            let IpAddr::V4(v4) = udp.ip() else {
                return;
            };
            let mut r = vec![5, 0, 0, 1];
            r.extend_from_slice(&v4.octets());
            r.extend_from_slice(&udp.port().to_be_bytes());
            r
        }
    };
    if s.write_all(&reply).is_err() {
        return;
    }
    if matches!(mode, Mode::Refused | Mode::BadBnd) {
        return;
    }
    // The association lives while this control connection is open.
    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
    let mut b = [0u8; 1];
    while !stop.load(Ordering::Relaxed) {
        match s.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

/// Answer a SOCKS5-UDP-wrapped DNS whoami query: TXT → "ip203.0.113.9",
/// A → 203.0.113.9. The response header names the query's own destination.
fn craft_response(packet: &[u8], mode: Mode) -> Option<Vec<u8>> {
    if packet.len() < 10 || packet[3] != 1 {
        return None;
    }
    let dst = [packet[4], packet[5], packet[6], packet[7]];
    let dns = &packet[10..];
    if dns.len() < 12 {
        return None;
    }
    let id = [dns[0], dns[1]];
    // question: name at 12, then QTYPE/QCLASS
    let mut i = 12;
    while i < dns.len() && dns[i] != 0 {
        i += 1 + dns[i] as usize;
    }
    i += 1;
    if i + 4 > dns.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[i], dns[i + 1]]);
    let question = &dns[12..i + 4];
    if mode == Mode::TxtSilent && qtype == 16 {
        return None;
    }
    let rdata: Vec<u8> = if qtype == 16 {
        let s = format!("ip{EXIT}");
        let mut v = vec![s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        v
    } else {
        let o: [u8; 4] = EXIT.parse::<std::net::Ipv4Addr>().ok()?.octets();
        o.to_vec()
    };
    let mut resp = Vec::new();
    resp.extend_from_slice(&id);
    resp.extend_from_slice(&[0x81, 0x80]);
    resp.extend_from_slice(&1u16.to_be_bytes()); // QD
    resp.extend_from_slice(&1u16.to_be_bytes()); // AN
    resp.extend_from_slice(&[0, 0, 0, 0]);
    resp.extend_from_slice(question);
    resp.extend_from_slice(&[0xC0, 0x0C]); // answer name pointer
    resp.extend_from_slice(&qtype.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&20u32.to_be_bytes());
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata);
    let mut out = vec![0, 0, 0, 1];
    out.extend_from_slice(&dst);
    out.extend_from_slice(&53u16.to_be_bytes());
    out.extend_from_slice(&resp);
    Some(out)
}

fn run(g: &Gateway, timeout: Duration) -> UdpResult {
    udp::check("u", "p", "127.0.0.1", g.tcp.port(), &[], &[], timeout)
}

#[test]
fn associate_with_auth_and_whoami_txt() {
    let g = spawn(Mode::Auth);
    let r = run(&g, Duration::from_secs(3));
    assert!(r.ok, "{:?}", r.detail);
    assert_eq!(r.kind, UdpKind::Ok);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
}

#[test]
fn no_auth_method_also_works() {
    let g = spawn(Mode::NoAuth);
    let r = run(&g, Duration::from_secs(3));
    assert!(r.ok, "{:?}", r.detail);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
}

#[test]
fn refused_points_at_the_dashboard_toggle() {
    let g = spawn(Mode::Refused);
    let r = run(&g, Duration::from_secs(3));
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::Refused);
    assert!(r.hint().unwrap().contains("Enable UDP support"));
}

#[test]
fn wrong_password_is_auth_not_network() {
    let g = spawn(Mode::Auth);
    let r = udp::check(
        "u",
        "wrong",
        "127.0.0.1",
        g.tcp.port(),
        &[],
        &[],
        Duration::from_secs(3),
    );
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::Auth);
}

#[test]
fn reject_auth_mode_is_auth() {
    let g = spawn(Mode::RejectAuth);
    let r = run(&g, Duration::from_secs(3));
    assert_eq!(r.kind, UdpKind::Auth);
}

#[test]
fn no_acceptable_method_is_auth() {
    let g = spawn(Mode::NoMethod);
    let r = run(&g, Duration::from_secs(3));
    assert_eq!(r.kind, UdpKind::Auth);
}

#[test]
fn silent_relay_is_noanswer_and_names_enhanced_mode() {
    let g = spawn(Mode::SilentUdp);
    let r = run(&g, Duration::from_secs(1));
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::NoAnswer);
    assert!(r.hint().unwrap().contains("Enhanced Mode"));
}

#[test]
fn port_zero_bnd_is_other() {
    let g = spawn(Mode::BadBnd);
    let r = run(&g, Duration::from_secs(3));
    assert_eq!(r.kind, UdpKind::Other);
}

#[test]
fn opendns_a_fallback_answers_when_txt_is_silent() {
    let g = spawn(Mode::TxtSilent);
    let r = run(&g, Duration::from_secs(1));
    assert!(r.ok, "{:?}", r.detail);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
}

#[test]
fn pinned_ips_bypass_the_local_resolver() {
    let g = spawn(Mode::Auth);
    // The hostname does not exist; only the pin can reach the gateway.
    let r = udp::check(
        "u",
        "p",
        "nonexistent.invalid",
        g.tcp.port(),
        &["127.0.0.1".to_string()],
        &[],
        Duration::from_secs(3),
    );
    assert!(r.ok, "{:?}", r.detail);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
}

#[test]
fn unspecified_bnd_is_repinned_to_the_gateway_ips() {
    let g = spawn(Mode::UnspecifiedBnd);
    // Simulates the routed path: the TCP peer is the local forwarder, so
    // the 0.0.0.0 BND must be re-pinned to the real gateway address.
    let r = udp::check(
        "u",
        "p",
        "127.0.0.1",
        g.tcp.port(),
        &[],
        &["127.0.0.1".to_string()],
        Duration::from_secs(3),
    );
    assert!(r.ok, "{:?}", r.detail);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
}

#[test]
fn unspecified_bnd_without_a_pin_through_a_local_peer_is_other() {
    let g = spawn(Mode::UnspecifiedBnd);
    let r = udp::check(
        "u",
        "p",
        "127.0.0.1",
        g.tcp.port(),
        &[],
        &[],
        Duration::from_secs(3),
    );
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::Other);
    assert!(r.detail.unwrap().contains("[Host] pin"));
}

#[test]
fn dead_port_is_network() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let r = udp::check(
        "u",
        "p",
        "127.0.0.1",
        addr.port(),
        &[],
        &[],
        Duration::from_secs(1),
    );
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::Network);
}

/// A listener that is bound but never accepts: the kernel completes the TCP
/// handshake into the backlog, so connect succeeds, but no SOCKS5 answer
/// ever comes — the field's stale-pin blackhole (os error 35 EAGAIN).
#[test]
fn tcp_accepted_but_silent_is_an_honest_network_timeout() {
    let blackhole = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = blackhole.local_addr().unwrap().port();
    let r = udp::check(
        "u",
        "p",
        "127.0.0.1",
        port,
        &["127.0.0.1".to_string()],
        &[],
        Duration::from_secs(1),
    );
    assert!(!r.ok);
    assert_eq!(r.kind, UdpKind::Network);
    assert!(r.hint().unwrap().contains("stale pin"));
    let detail = r.detail.unwrap();
    assert!(
        detail.contains("did not answer") && detail.contains("timeout"),
        "expected an honest timeout detail, got: {detail}"
    );
    drop(blackhole);
}

/// The first pinned IP blackholes at the SOCKS5 layer; the probe must fall
/// through to the next pin and succeed (field run 1 vs run 2). The two pins
/// share the gateway port but sit on different loopback addresses.
#[test]
#[cfg(target_os = "linux")]
fn stale_first_pin_falls_through_to_a_working_one() {
    let g = spawn(Mode::Auth);
    let port = g.tcp.port();
    // Same port, different loopback IP: bound, never accepted.
    let blackhole = TcpListener::bind(("127.0.0.2", port)).unwrap();
    let r = udp::check(
        "u",
        "p",
        "nonexistent.invalid",
        port,
        &["127.0.0.2".to_string(), "127.0.0.1".to_string()],
        &[],
        Duration::from_secs(2),
    );
    assert!(
        r.ok,
        "expected fall-through to the working pin: {:?}",
        r.detail
    );
    assert_eq!(r.kind, UdpKind::Ok);
    assert_eq!(r.exit_ip.as_deref(), Some(EXIT));
    drop(blackhole);
}
