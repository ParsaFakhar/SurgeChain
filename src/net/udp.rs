//! Slice 51: the WebRTC path — a SOCKS5 UDP ASSOCIATE probe against the
//! NodeMaven gateway, then a DNS "whoami" query through the relay to reveal
//! the UDP exit IP (the address a STUN server would see as the srflx
//! candidate).
//!
//! Why this exists: NodeMaven residential UDP over SOCKS5 is OFF by default
//! (dashboard "Enable UDP support", SOURCES run 33). With the toggle OFF the
//! gateway refuses UDP ASSOCIATE and WebRTC cannot ride the residential
//! exit; with it ON the UDP peer may still differ from the TCP peer. Only a
//! real ASSOCIATE + a real UDP round-trip can tell these apart.
//!
//! Routing (commands::udp_check_routed): the TCP control connection rides
//! the ConnectForwarder through Surge while the chain is up, so it egresses
//! at Mullvad like the data plane; the UDP datagrams to the returned BND
//! address ride the VIF (FINAL,Mullvad) when Enhanced Mode is ON — the same
//! Mullvad exit, so a source-IP association check at the gateway holds.
//! With Surge down this is the labeled bootstrap dial (direct).
//!
//! Whoami mechanisms (SOURCES run 36): TXT `whoami.ds.akahelp.net` answered
//! by any recursive resolver carries the pairs `ip`/`<addr>`, `ns`/
//! `<resolver>`, `ecs`/`<subnet>` as SEPARATE character-strings on the wire
//! (DoH JSON concatenates each pair into one string like `ip<addr>`); the
//! address after `ip` is the source IP of the query. Fallback: A
//! `myip.opendns.com` sent to 208.67.222.222, which OpenDNS answers with
//! the client's IP.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// Cap for the TCP control phase (connect + SOCKS5 exchange).
const TCP_BUDGET_CAP: Duration = Duration::from_secs(10);
/// Cap for ONE UDP whoami round-trip (two resolvers are tried in order).
const UDP_WAIT_CAP: Duration = Duration::from_secs(3);

/// One UDP-probe outcome. Mirrors nodemaven::CheckKind so the verify output
/// and the fallback policy read the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpKind {
    /// ASSOCIATE accepted and a whoami answer came back.
    Ok,
    /// The gateway explicitly refused the ASSOCIATE command (rep 0x01/0x02/
    /// 0x07/0x08) — the dashboard UDP toggle is the first thing to check.
    Refused,
    /// Wrong login/password, or no acceptable auth method.
    Auth,
    /// Nothing answered on TCP, or the relay path is unreachable.
    Network,
    /// ASSOCIATE accepted but no UDP answer within the budget.
    NoAnswer,
    /// It answered, but not with a usable SOCKS5/DNS reply.
    Other,
}

/// Outcome of the UDP-relay probe.
#[derive(Debug, Clone)]
pub struct UdpResult {
    pub ok: bool,
    pub kind: UdpKind,
    pub exit_ip: Option<String>,
    pub detail: Option<String>,
}

impl UdpResult {
    fn err(kind: UdpKind, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            kind,
            exit_ip: None,
            detail: Some(detail.into()),
        }
    }

    /// One next step for the user, or `None` when the probe passed.
    pub fn hint(&self) -> Option<&'static str> {
        match self.kind {
            UdpKind::Ok => None,
            UdpKind::Refused => Some(
                "the gateway refused UDP ASSOCIATE. NodeMaven residential UDP is OFF by \
                 default: dashboard.nodemaven.com -> Residential & Mobile -> Proxy Setup -> \
                 Authentication -> Residential card -> Protocol SOCKS5 -> \"Enable UDP \
                 support\". Until it is ON, WebRTC STUN UDP cannot ride the residential \
                 exit (the leak guard REJECTs it instead of leaking it).",
            ),
            UdpKind::Auth => Some(
                "the gateway refused the login/password pair for the UDP probe: copy the \
                 Proxy Username and Proxy Password from dashboard.nodemaven.com -> Proxy \
                 Setup (the account e-mail/password is a different pair).",
            ),
            UdpKind::Network => Some(
                "no usable SOCKS5 answer from the gateway (no TCP answer, or TCP accepted \
                 but the exchange timed out): check this machine's network/firewall and the \
                 pinned [Host] IPs (a stale pin can blackhole — re-run setup to re-resolve), \
                 or pass --no-udp-check to skip",
            ),
            UdpKind::NoAnswer => Some(
                "UDP ASSOCIATE was accepted but no DNS answer came back. If Surge Enhanced \
                 Mode is OFF, the probe's UDP datagrams leave from the REAL IP and the \
                 gateway may drop them (source mismatch) — turn Enhanced Mode ON. A \
                 network that blocks UDP, or a residential UDP peer that is down, does \
                 the same.",
            ),
            UdpKind::Other => {
                Some("the gateway's UDP reply was not usable SOCKS5/DNS; check --nm-host/--nm-port")
            }
        }
    }
}

/// Probe the gateway's UDP relay: SOCKS5 UDP ASSOCIATE on TCP, then a DNS
/// whoami through the returned relay endpoint. `host`/`port` is the SOCKS5
/// server to dial (127.0.0.1:forwarder when routed through Surge);
/// `host_ips` are pinned A records tried FIRST on a direct dial (a poisoned
/// local resolver cannot lie about them). `gateway_ips` are the REAL
/// gateway's pinned A records: when the ASSOCIATE reply says BND.ADDR
/// 0.0.0.0 ("same host as the TCP connection") and the control connection
/// runs through the local forwarder, the TCP peer is 127.0.0.1, not the
/// gateway — the relay address is re-pinned to these instead. `timeout`
/// bounds the whole probe.
pub fn check(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    host_ips: &[String],
    gateway_ips: &[String],
    timeout: Duration,
) -> UdpResult {
    let tcp_budget = timeout.min(TCP_BUDGET_CAP);
    let candidates = match candidates(host, port, host_ips) {
        Ok(c) => c,
        Err(e) => return UdpResult::err(UdpKind::Network, e),
    };
    // Try EVERY candidate through the whole SOCKS5 exchange, not just the
    // first one that accepts TCP. A stale pinned IP can complete the TCP
    // handshake (kernel backlog / load balancer) yet never answer the
    // greeting; stopping there surfaced as a misleading "no TCP answer"
    // even though other pins worked (field report 2026-12-30: run 1 had a
    // single stale pin and failed with os error 35 EAGAIN; run 2 had five
    // pins and worked). Definitive answers (Refused/Auth/Other) stop at
    // once; only a transport/timeout failure falls through to the next pin.
    let mut last: Option<(UdpKind, String)> = None;
    for addr in candidates {
        let mut stream = match TcpStream::connect_timeout(&addr, tcp_budget) {
            Ok(s) => s,
            Err(e) => {
                last = Some((UdpKind::Network, format!("{addr}: {e}")));
                continue;
            }
        };
        // connect_timeout flips the socket non-blocking internally; make the
        // blocking + SO_RCVTIMEO semantics explicit so a slow gateway reads
        // as a timeout, not an instant EAGAIN (macOS os error 35).
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(tcp_budget));
        let _ = stream.set_write_timeout(Some(tcp_budget));
        let (mut relay, bnd_unspecified) = match associate(&mut stream, username, password) {
            Ok(a) => a,
            Err((kind, detail)) => {
                if kind == UdpKind::Network {
                    last = Some((kind, detail));
                    continue;
                }
                return UdpResult::err(kind, detail);
            }
        };
        if bnd_unspecified {
            if let Some(ip) = gateway_ips.iter().find_map(|s| s.parse::<IpAddr>().ok()) {
                relay.set_ip(ip);
            } else if relay.ip().is_loopback() {
                return UdpResult::err(
                    UdpKind::Other,
                    "the gateway returned an unspecified UDP relay address (0.0.0.0) and the \
                     control connection runs through the local forwarder, so the TCP peer is \
                     not the gateway; no pinned gateway IPs are known — re-run setup so the \
                     [Host] pin exists",
                );
            }
        }
        let wait = timeout.min(UDP_WAIT_CAP);
        // The TCP control connection must stay open for the association to live.
        let exit = whoami_via_relay(relay, wait);
        drop(stream);
        return match exit {
            Some(ip) => UdpResult {
                ok: true,
                kind: UdpKind::Ok,
                exit_ip: Some(ip.clone()),
                detail: Some(format!("UDP relay {relay}, whoami exit {ip}")),
            },
            None => UdpResult::err(
                UdpKind::NoAnswer,
                format!(
                    "UDP relay {relay} accepted the association but no whoami answer came back"
                ),
            ),
        };
    }
    let (kind, detail) = last.unwrap_or((
        UdpKind::Network,
        format!("no TCP answer from {host}:{port}"),
    ));
    UdpResult::err(kind, detail)
}

/// Candidate SOCKS5 endpoints: pinned IPs first (no local DNS), then the
/// hostname via the system resolver when nothing is pinned.
fn candidates(host: &str, port: u16, host_ips: &[String]) -> Result<Vec<SocketAddr>, String> {
    let mut v: Vec<SocketAddr> = Vec::new();
    for ip in host_ips {
        if let Ok(ip) = ip.parse::<IpAddr>() {
            v.push(SocketAddr::new(ip, port));
        }
    }
    if v.is_empty() {
        match (host, port).to_socket_addrs() {
            Ok(addrs) => v.extend(addrs),
            Err(e) => return Err(format!("cannot resolve {host}: {e}")),
        }
    }
    if v.is_empty() {
        return Err(format!("no addresses for {host}:{port}"));
    }
    Ok(v)
}

/// SOCKS5 greeting + RFC 1929 auth + UDP ASSOCIATE (CMD 3). Returns the
/// relay endpoint (BND.ADDR:BND.PORT) the UDP datagrams must be sent to,
/// and whether BND.ADDR was unspecified (the caller may need to re-pin it).
fn associate(
    s: &mut TcpStream,
    username: &str,
    password: &str,
) -> Result<(SocketAddr, bool), (UdpKind, String)> {
    let net = |e: std::io::Error| {
        // A read/write timeout (macOS EAGAIN os error 35, Linux EAGAIN 11,
        // or TimedOut) means TCP connected but the gateway never answered
        // this step — not "no TCP answer". Name it honestly so the caller
        // can fall through to the next pinned IP.
        if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut {
            (
                UdpKind::Network,
                "the gateway accepted TCP but did not answer the SOCKS5 exchange in time \
                 (timeout)"
                    .to_string(),
            )
        } else {
            (UdpKind::Network, format!("SOCKS5 exchange failed: {e}"))
        }
    };
    // Offer no-auth AND user/pass; the gateway picks.
    s.write_all(&[5, 2, 0, 2]).map_err(net)?;
    let mut m = [0u8; 2];
    s.read_exact(&mut m).map_err(net)?;
    if m[0] != 5 {
        return Err((UdpKind::Other, format!("not SOCKS5 (version {})", m[0])));
    }
    match m[1] {
        0 => {}
        2 => {
            if username.len() > 255 || password.len() > 255 {
                return Err((
                    UdpKind::Auth,
                    "credentials too long for SOCKS5 user/pass auth (255 bytes max)".into(),
                ));
            }
            let mut req = vec![1u8, username.len() as u8];
            req.extend_from_slice(username.as_bytes());
            req.push(password.len() as u8);
            req.extend_from_slice(password.as_bytes());
            s.write_all(&req).map_err(net)?;
            let mut a = [0u8; 2];
            s.read_exact(&mut a).map_err(net)?;
            if a[1] != 0 {
                return Err((
                    UdpKind::Auth,
                    "the gateway refused the login/password pair (UDP probe)".into(),
                ));
            }
        }
        0xFF => {
            return Err((
                UdpKind::Auth,
                "the gateway accepted none of the offered auth methods".into(),
            ))
        }
        other => {
            return Err((
                UdpKind::Other,
                format!("unexpected SOCKS5 auth method {other}"),
            ))
        }
    }
    // CMD = UDP ASSOCIATE, client address 0.0.0.0:0 (NAT-friendly: the
    // gateway should accept datagrams from whatever source it sees).
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).map_err(net)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(net)?;
    if head[0] != 5 {
        return Err((UdpKind::Other, format!("not SOCKS5 (version {})", head[0])));
    }
    if head[1] != 0 {
        let (kind, why) = rep_kind(head[1]);
        return Err((
            kind,
            format!("UDP ASSOCIATE refused: {why} (rep {:#04x})", head[1]),
        ));
    }
    let mut rest = Vec::new();
    match head[3] {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).map_err(net)?;
            rest.extend_from_slice(&b);
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).map_err(net)?;
            rest.extend_from_slice(&b);
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(net)?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).map_err(net)?;
            rest.push(l[0]);
            rest.extend_from_slice(&b);
        }
        other => return Err((UdpKind::Other, format!("unknown BND.ADDR type {other}"))),
    }
    let (mut addr, _) = bnd_addr(head[3], &rest).ok_or_else(|| {
        (
            UdpKind::Other,
            "malformed BND.ADDR in the ASSOCIATE reply".into(),
        )
    })?;
    if addr.port() == 0 {
        return Err((
            UdpKind::Other,
            "the gateway returned UDP relay port 0 (no usable relay endpoint)".into(),
        ));
    }
    // 0.0.0.0 / :: means "the same host as this TCP connection". Through
    // the local CONNECT forwarder that peer is 127.0.0.1, NOT the gateway;
    // the flag lets check() re-pin the relay to the real gateway address.
    let unspecified = addr.ip().is_unspecified();
    if unspecified {
        if let Ok(peer) = s.peer_addr() {
            addr.set_ip(peer.ip());
        }
    }
    Ok((addr, unspecified))
}

/// Map a non-zero SOCKS5 reply code. Explicit refusals of the command point
/// at the dashboard UDP toggle first; unreachable-style codes are network.
fn rep_kind(rep: u8) -> (UdpKind, &'static str) {
    match rep {
        0x01 => (UdpKind::Refused, "general SOCKS server failure"),
        0x02 => (UdpKind::Refused, "not allowed by ruleset"),
        0x03 => (UdpKind::Network, "network unreachable"),
        0x04 => (UdpKind::Network, "host unreachable"),
        0x05 => (UdpKind::Network, "connection refused"),
        0x06 => (UdpKind::Network, "TTL expired"),
        0x07 => (
            UdpKind::Refused,
            "command not supported (UDP relay disabled)",
        ),
        0x08 => (UdpKind::Refused, "address type not supported"),
        _ => (UdpKind::Other, "unknown reply code"),
    }
}

/// Parse BND.ADDR:BND.PORT from the bytes after the 4-byte reply head.
/// Returns the address and the number of bytes consumed.
fn bnd_addr(atyp: u8, buf: &[u8]) -> Option<(SocketAddr, usize)> {
    match atyp {
        1 => {
            if buf.len() < 6 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 6))
        }
        4 => {
            if buf.len() < 18 {
                return None;
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Some((SocketAddr::new(IpAddr::V6(o.into()), port), 18))
        }
        3 => {
            let len = *buf.first()? as usize;
            if buf.len() < 1 + len + 2 {
                return None;
            }
            let name = std::str::from_utf8(&buf[1..1 + len]).ok()?;
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            let ip: IpAddr = name.parse().ok()?;
            Some((SocketAddr::new(ip, port), 1 + len + 2))
        }
        _ => None,
    }
}

/// Two whoami queries in order: Akamai TXT via 8.8.8.8, then OpenDNS A via
/// its own resolver. The first parseable answer wins.
fn whoami_via_relay(relay: SocketAddr, wait: Duration) -> Option<String> {
    const QUERIES: [(&str, &str, u16); 2] = [
        ("whoami.ds.akahelp.net", "8.8.8.8", 16),
        ("myip.opendns.com", "208.67.222.222", 1),
    ];
    for (name, server, qtype) in QUERIES {
        let id = rand_id();
        let query = dns_query(name, qtype, id);
        let server: Ipv4Addr = server.parse().ok()?;
        if let Some(resp) = udp_roundtrip(relay, server, &query, wait) {
            if let Some(ip) = dns_answer_ip(&resp, id) {
                return Some(ip);
            }
        }
    }
    None
}

fn rand_id() -> u16 {
    let mut b = [0u8; 2];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    u16::from_be_bytes(b)
}

/// One SOCKS5-UDP round-trip: wrap the DNS payload, send it to the relay,
/// wait for the unwrapped answer. Datagrams from other sources are ignored.
fn udp_roundtrip(
    relay: SocketAddr,
    dst: Ipv4Addr,
    payload: &[u8],
    wait: Duration,
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(wait)).ok()?;
    let packet = wrap_udp(dst, 53, payload);
    sock.send_to(&packet, relay).ok()?;
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 65535];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        sock.set_read_timeout(Some(left)).ok()?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from != relay {
                    continue;
                }
                if let Some(dns) = unwrap_udp(&buf[..n]) {
                    return Some(dns.to_vec());
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

/// SOCKS5 UDP request header (RFC 1928 §7): RSV(2) FRAG(1) ATYP(1) ADDR PORT.
fn wrap_udp(dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0, 0, 0, 1];
    v.extend_from_slice(&dst.octets());
    v.extend_from_slice(&port.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Strip the SOCKS5 UDP header from a relay datagram. Fragmented datagrams
/// (FRAG != 0) are dropped — a DNS answer this small never fragments.
fn unwrap_udp(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < 5 || buf[2] != 0 {
        return None;
    }
    let rest = &buf[4..];
    let off = match buf[3] {
        1 => 4,
        4 => 16,
        3 => 1 + *rest.first()? as usize,
        _ => return None,
    };
    if rest.len() < off + 2 {
        return None;
    }
    Some(&rest[off + 2..])
}

/// Minimal DNS query payload (no IP/UDP wrapper — the SOCKS5 UDP header
/// carries it): standard recursive query, one question.
fn dns_query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut qname = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        qname.push(label.len() as u8);
        qname.extend_from_slice(label.as_bytes());
    }
    qname.push(0);
    let mut dns = Vec::with_capacity(12 + qname.len() + 4);
    dns.extend_from_slice(&id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    dns.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    dns.extend_from_slice(&qname);
    dns.extend_from_slice(&qtype.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    dns
}

/// Extract the client IP from a whoami answer: an A record (OpenDNS) or a
/// TXT record (Akamai). The TXT wire format is the character-string `ip`
/// FOLLOWED BY the address as the next string (live-confirmed run 36);
/// the concatenated `ip<addr>` form (what DoH JSON shows) is accepted too.
/// Bounds-checked; the id and the QR bit must match a response to OUR query.
fn dns_answer_ip(dns: &[u8], expect_id: u16) -> Option<String> {
    if dns.len() < 12 || dns[..2] != expect_id.to_be_bytes() || dns[2] & 0x80 == 0 {
        return None;
    }
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    let mut i = 12usize;
    for _ in 0..qdcount {
        i = skip_name(dns, i)?;
        i += 4; // QTYPE + QCLASS
    }
    let mut ip_next = false;
    for _ in 0..ancount {
        i = skip_name(dns, i)?;
        if i + 10 > dns.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([dns[i], dns[i + 1]]);
        let rdlen = u16::from_be_bytes([dns[i + 8], dns[i + 9]]) as usize;
        i += 10;
        if i + rdlen > dns.len() {
            return None;
        }
        let rdata = &dns[i..i + rdlen];
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
        }
        if rtype == 16 {
            let mut j = 0;
            while j < rdata.len() {
                let len = rdata[j] as usize;
                j += 1;
                if j + len > rdata.len() {
                    break;
                }
                let text = &rdata[j..j + len];
                if ip_next {
                    ip_next = false;
                    if let Some(ip) = std::str::from_utf8(text)
                        .ok()
                        .and_then(|t| t.trim().parse::<Ipv4Addr>().ok())
                    {
                        return Some(ip.to_string());
                    }
                }
                if text == b"ip" {
                    ip_next = true;
                } else if let Some(rest) = text.strip_prefix(b"ip") {
                    let rest = rest.strip_prefix(b" ").unwrap_or(rest);
                    if let Ok(text) = std::str::from_utf8(rest) {
                        if let Ok(ip) = text.trim().parse::<Ipv4Addr>() {
                            return Some(ip.to_string());
                        }
                    }
                }
                j += len;
            }
        }
        i += rdlen;
    }
    None
}

/// Skip a (possibly compressed) DNS name; return the offset after it.
fn skip_name(dns: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *dns.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(i + 2); // compression pointer: 2 bytes, no follow
        }
        i += 1 + len as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_encodes_name_and_type() {
        let q = dns_query("myip.opendns.com", 1, 0x1234);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0, 1]);
        let want: &[u8] = &[
            4, b'm', b'y', b'i', b'p', 7, b'o', b'p', b'e', b'n', b'd', b'n', b's', 3, b'c', b'o',
            b'm', 0, 0, 1, 0, 1,
        ];
        assert_eq!(&q[12..], want);
        let txt = dns_query("whoami.ds.akahelp.net", 16, 7);
        assert_eq!(&txt[txt.len() - 4..], &[0, 16, 0, 1]);
    }

    /// Build a DNS response with one answer (name = compression pointer).
    fn response(id: u16, qtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&id.to_be_bytes());
        d.extend_from_slice(&[0x81, 0x80]); // response, recursion available
        d.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        d.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        d.extend_from_slice(&[0, 0, 0, 0]);
        d.extend_from_slice(&[6, b'w', b'h', b'o', b'a', b'm', b'i', 0]);
        d.extend_from_slice(&qtype.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&[0xC0, 0x0C]); // answer name -> offset 12
        d.extend_from_slice(&qtype.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&20u32.to_be_bytes()); // TTL
        d.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        d.extend_from_slice(rdata);
        d
    }

    fn txt_strings(strings: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for s in strings {
            v.push(s.len() as u8);
            v.extend_from_slice(s);
        }
        v
    }

    #[test]
    fn parses_opendns_a_answer() {
        let d = response(0xABCD, 1, &[203, 0, 113, 9]);
        assert_eq!(dns_answer_ip(&d, 0xABCD).as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn parses_akamai_txt_ip_string_in_any_order() {
        // Concatenated form (what DoH JSON shows): one string, no space.
        let rdata = txt_strings(&[b"ns8.8.8.8", b"ip203.0.113.9", b"ecs203.0.113.0/24/24"]);
        let d = response(7, 16, &rdata);
        assert_eq!(dns_answer_ip(&d, 7).as_deref(), Some("203.0.113.9"));
        // Tolerate a spaced variant too.
        let rdata = txt_strings(&[b"ip 203.0.113.9"]);
        let d = response(7, 16, &rdata);
        assert_eq!(dns_answer_ip(&d, 7).as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn parses_wire_format_split_ip_strings() {
        // Live-confirmed UDP rdata (run 36): "ip" and the address are
        // SEPARATE character-strings, in pairs ecs/ns/ip in any order.
        let rdata = txt_strings(&[
            b"ecs",
            b"203.0.113.0/24/24",
            b"ip",
            b"203.0.113.9",
            b"ns",
            b"8.8.8.8",
        ]);
        let d = response(7, 16, &rdata);
        assert_eq!(dns_answer_ip(&d, 7).as_deref(), Some("203.0.113.9"));
        let pair = txt_strings(&[b"ip", b"203.0.113.9"]);
        let d = response(7, 16, &pair);
        assert_eq!(dns_answer_ip(&d, 7).as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn split_ip_marker_with_garbage_next_string_is_ignored() {
        let d = response(
            7,
            16,
            &txt_strings(&[b"ip", b"not-an-ip", b"ns", b"8.8.8.8"]),
        );
        assert!(dns_answer_ip(&d, 7).is_none());
    }

    #[test]
    fn rejects_wrong_id_query_bit_and_truncation() {
        let d = response(1, 1, &[203, 0, 113, 9]);
        assert!(dns_answer_ip(&d, 2).is_none(), "wrong id");
        let mut q = d.clone();
        q[2] &= !0x80; // QR off = a query, not a response
        assert!(dns_answer_ip(&q, 1).is_none());
        assert!(dns_answer_ip(&d[..d.len() - 1], 1).is_none(), "truncated");
        assert!(dns_answer_ip(&[], 1).is_none());
        let no_ip = response(3, 16, &txt_strings(&[b"ns8.8.8.8"]));
        assert!(dns_answer_ip(&no_ip, 3).is_none(), "no ip string");
    }

    #[test]
    fn udp_header_round_trips_and_rejects_fragments() {
        let payload = dns_query("x.test", 1, 9);
        let p = wrap_udp(Ipv4Addr::new(8, 8, 8, 8), 53, &payload);
        assert_eq!(unwrap_udp(&p), Some(payload.as_slice()));
        let mut frag = p.clone();
        frag[2] = 1;
        assert!(unwrap_udp(&frag).is_none(), "fragmented");
        assert!(unwrap_udp(&[0, 0, 0]).is_none(), "short");
        // domain ATYP unwrap
        let mut d = vec![0, 0, 0, 3, 4];
        d.extend_from_slice(b"test");
        d.extend_from_slice(&53u16.to_be_bytes());
        d.extend_from_slice(&payload);
        assert_eq!(unwrap_udp(&d), Some(payload.as_slice()));
    }

    #[test]
    fn bnd_addr_parses_v4_v6_and_rejects_short() {
        let (a, n) = bnd_addr(1, &[127, 0, 0, 1, 0x1F, 0x90]).unwrap();
        assert_eq!(a, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(n, 6);
        assert!(bnd_addr(1, &[1, 2, 3]).is_none());
        let mut v6 = [0u8; 18];
        v6[15] = 1;
        v6[16] = 0x1F;
        v6[17] = 0x90;
        let (a, _) = bnd_addr(4, &v6).unwrap();
        assert_eq!(a.port(), 8080);
        assert!(a.ip().is_ipv6());
        assert!(bnd_addr(9, &[0; 20]).is_none());
    }

    #[test]
    fn rep_codes_map_to_actionable_kinds() {
        assert_eq!(rep_kind(0x07).0, UdpKind::Refused);
        assert_eq!(rep_kind(0x01).0, UdpKind::Refused);
        assert_eq!(rep_kind(0x02).0, UdpKind::Refused);
        assert_eq!(rep_kind(0x08).0, UdpKind::Refused);
        assert_eq!(rep_kind(0x03).0, UdpKind::Network);
        assert_eq!(rep_kind(0x05).0, UdpKind::Network);
        assert_eq!(rep_kind(0x99).0, UdpKind::Other);
    }

    #[test]
    fn hints_name_the_dashboard_toggle_and_enhanced_mode() {
        let refused = UdpResult::err(UdpKind::Refused, "x");
        assert!(refused.hint().unwrap().contains("Enable UDP support"));
        let silent = UdpResult::err(UdpKind::NoAnswer, "x");
        assert!(silent.hint().unwrap().contains("Enhanced Mode"));
        let ok = UdpResult {
            ok: true,
            kind: UdpKind::Ok,
            exit_ip: Some("203.0.113.9".into()),
            detail: None,
        };
        assert!(ok.hint().is_none());
    }
}
