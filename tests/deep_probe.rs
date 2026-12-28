//! Integration tests for the `doctor --network` deep probe (slice 33).
//!
//! No live network: every probe is pointed at a local listener that
//! misbehaves in a scripted way (accept + stall, close at once, answer with
//! garbage). The unit-level logic (DoH parsing, phase classification,
//! verdict) is pinned in `src/net/health.rs`.
//!
//! The connect budget is kept BELOW the total timeout in every probe here —
//! that is the setting the doctor uses (10 s connect, 12 s total) and what
//! makes a stalled TLS handshake ("client error (Connect)") readable apart
//! from a response that never comes (bare timeout).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use surgechain::net::health::{doh_query, forced_ip_probe_with, phase_of, DohKind, Phase};
use std::net::IpAddr;

fn localhost() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

/// Serve ONE HTTP response (status + body), then stop. Returns the base URL.
fn serve_once(status: u16, body: &'static str) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            s.set_nonblocking(false).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    (format!("http://{addr}/dns-query"), h)
}

/// A listener that accepts one connection and then stalls: it reads what the
/// client sends (the TLS ClientHello) and never answers, so the TLS
/// handshake hangs. The client's own connect budget ends it.
fn stall_on_connect() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            s.set_nonblocking(false).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf); // the ClientHello, unanswered
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    (port, h)
}

#[test]
fn a_handshake_that_never_answers_is_a_tls_failure_not_a_connect_one() {
    let (port, h) = stall_on_connect();
    // connect budget 1 s, total 4 s: the connect timeout fires first.
    let p = forced_ip_probe_with(
        localhost(),
        port,
        Duration::from_secs(1),
        Duration::from_secs(4),
    );
    let _ = h.join();
    println!("stalled handshake: phase={:?} detail={}", p.phase, p.detail);
    assert!(p.status.is_none(), "{p:?}");
    assert_eq!(p.phase, Phase::Tls, "{}", p.detail);
    assert!(p.ms < 3000, "{} ms", p.ms);
    let s = p.summary();
    assert!(s.contains("tls"), "{s}");
}

#[test]
fn a_closed_port_is_a_connect_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener); // the port is closed now
    let p = forced_ip_probe_with(
        localhost(),
        port,
        Duration::from_secs(1),
        Duration::from_secs(3),
    );
    println!("closed port: phase={:?} detail={}", p.phase, p.detail);
    assert!(p.status.is_none(), "{p:?}");
    assert_eq!(p.phase, Phase::Connect, "{}", p.detail);
}

#[test]
fn a_peer_that_answers_plain_http_to_a_tls_client_dies_in_the_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot a tls server");
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let p = forced_ip_probe_with(
        localhost(),
        port,
        Duration::from_secs(1),
        Duration::from_secs(3),
    );
    let _ = h.join();
    println!("plain-http peer: phase={:?} detail={}", p.phase, p.detail);
    assert!(p.status.is_none(), "{p:?}");
    assert_eq!(p.phase, Phase::Tls, "{}", p.detail);
}

#[test]
fn a_peer_that_accepts_and_says_nothing_is_not_mistaken_for_a_working_api() {
    // Whatever the phase, a probe that got no HTTP status must never read as
    // `ok()` — the verdict keys on that.
    let (port, h) = stall_on_connect();
    let p = forced_ip_probe_with(
        localhost(),
        port,
        Duration::from_millis(500),
        Duration::from_secs(2),
    );
    let _ = h.join();
    assert!(!p.ok(), "{p:?}");
    assert!(p.range_honored == false);
    assert_eq!(p.body_bytes, 0);
}

#[test]
fn a_doh_answer_is_fetched_and_parsed_against_a_local_server() {
    let (url, h) = serve_once(
        200,
        r#"{"Status":0,"Answer":[{"name":"api.mullvad.net.","type":1,"TTL":60,"data":"45.83.223.193"}]}"#,
    );
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let a = doh_query(&client, &url, "api.mullvad.net", DohKind::A);
    let _ = h.join();
    assert!(a.ok(), "{a:?}");
    assert_eq!(a.addrs, vec!["45.83.223.193".parse::<IpAddr>().unwrap()]);
    assert_eq!(a.ttl, Some(60));
    assert_eq!(a.status, 0);
    assert!(a.ms < 5000);
}

#[test]
fn a_doh_endpoint_that_fails_is_an_error_not_a_wrong_answer() {
    // HTTP 500 from the DoH endpoint: the answer must be "no answer", never
    // an empty address list that reads like NXDOMAIN.
    let (url, h) = serve_once(500, "oops");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let a = doh_query(&client, &url, "api.mullvad.net", DohKind::A);
    let _ = h.join();
    assert!(!a.ok(), "{a:?}");
    assert!(a.error.is_some());
    assert!(a.addrs.is_empty());
}

#[test]
fn the_phase_labels_match_the_field_error_and_rank_by_depth() {
    // The 2026-12-26 field error, verbatim (HANDOFF/LAST_RUN.md).
    assert_eq!(
        phase_of("client error (Connect): tcp connect error: Operation timed out (os error 60)"),
        Phase::Connect
    );
    assert_eq!(Phase::Tls.label(), "tls");
    assert!(Phase::Tls.progress() > Phase::Connect.progress());
    assert!(Phase::Headers.progress() > Phase::Tls.progress());
    assert!(Phase::Done.progress() > Phase::Body.progress());
}
