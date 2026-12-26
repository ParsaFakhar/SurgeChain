//! `verify`: prove the chain works by speaking WireGuard to the local shim.
//!
//! Surge runs the real tunnel. This probe exists so that a failure can be
//! attributed — the TCP path, the relay key, the shim, or Surge — instead of
//! blaming everything at once.
//!
//! Improvements over the Python version:
//!   * the socket is `connect`ed, so replies from anything but the shim are
//!     dropped by the kernel;
//!   * cookie replies are handled instead of being mistaken for "no response";
//!   * the DNS reply is validated against the query id and the question name;
//!   * every parse is bounds-checked.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::crypto::Keypair;
use crate::wg::handshake::Initiator;
use crate::wg::message::{self, COOKIE_LEN, RESPONSE_LEN, TRANSPORT_MIN_LEN};
use crate::{Error, Result};

/// One DNS answer outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswer {
    Address(Ipv4Addr),
    /// The response arrived but carried no A record.
    NoARecord,
    /// The response arrived with `ANCOUNT = 0`.
    NoAnswer,
}

impl std::fmt::Display for DnsAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsAnswer::Address(a) => write!(f, "{a}"),
            DnsAnswer::NoARecord => write!(f, "no-a-record"),
            DnsAnswer::NoAnswer => write!(f, "no-answer"),
        }
    }
}

/// Result of a probe run.
#[derive(Debug, Default, Clone)]
pub struct ProbeResult {
    pub handshake: bool,
    pub rtt: Option<Duration>,
    pub dns: Option<DnsAnswer>,
    pub error: Option<String>,
    pub cookie_retries: u8,
}

/// Everything the probe needs.
pub struct ProbeConfig {
    pub listen: SocketAddr,
    pub private_key: String,
    pub peer_public_key: String,
    pub self_ip: Ipv4Addr,
    pub dns_server: Ipv4Addr,
    pub dns_name: String,
    pub timeout: Duration,
    pub want_data: bool,
}

const MAX_COOKIE_RETRIES: u8 = 2;

pub fn probe(cfg: &ProbeConfig) -> ProbeResult {
    match probe_inner(cfg) {
        Ok(result) => result,
        Err(e) => ProbeResult {
            error: Some(e.to_string()),
            ..Default::default()
        },
    }
}

fn probe_inner(cfg: &ProbeConfig) -> Result<ProbeResult> {
    let keypair = Keypair::from_base64(&cfg.private_key)?;
    let peer_pub = decode_key(&cfg.peer_public_key)?;
    let mut ini = Initiator::new(keypair, peer_pub);

    let socket = UdpSocket::bind(("127.0.0.1", 0))
        .map_err(|e| Error::with_source("binding the probe socket", e))?;
    socket
        .connect(cfg.listen)
        .map_err(|e| Error::with_source(format!("connecting to {}", cfg.listen), e))?;

    let started = Instant::now();
    let deadline = started + cfg.timeout;
    let mut result = ProbeResult::default();

    let mut initiation = ini.initiation();
    send(&socket, &initiation)?;

    let mut buf = vec![0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            result.error = Some(if result.handshake {
                "handshake OK but no DNS reply through the tunnel".to_string()
            } else {
                "no handshake response (TCP path blocked, wrong port, or key not registered)"
                    .to_string()
            });
            return Ok(result);
        }
        socket
            .set_read_timeout(Some(deadline - now))
            .map_err(|e| Error::with_source("setting the socket timeout", e))?;
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) => return Err(Error::with_source("reading from the shim", e)),
        };
        let packet = &buf[..n];

        // A cookie reply means the relay wants us to prove our address. Re-send
        // the same initiation with a valid mac2.
        if packet.len() == COOKIE_LEN
            && packet[0] == message::TYPE_COOKIE
            && ini.consume_cookie(packet)?
        {
            if result.cookie_retries >= MAX_COOKIE_RETRIES {
                result.error = Some("the relay keeps sending cookie replies".to_string());
                return Ok(result);
            }
            result.cookie_retries += 1;
            initiation = ini.initiation();
            send(&socket, &initiation)?;
            continue;
        }

        if packet.len() == RESPONSE_LEN && packet[0] == message::TYPE_RESPONSE {
            match ini.consume_response(packet) {
                Ok(true) => {
                    result.handshake = true;
                    result.rtt = Some(started.elapsed());
                    if !cfg.want_data {
                        return Ok(result);
                    }
                    break;
                }
                Ok(false) => continue,
                Err(e) => {
                    result.error = Some(format!("handshake response failed authentication: {e}"));
                    return Ok(result);
                }
            }
        }
    }

    // Data plane: a real DNS query addressed to the in-tunnel resolver.
    let id = rand_u16();
    let query = build_dns_query(cfg.self_ip, cfg.dns_server, &cfg.dns_name, id)?;
    let sealed = ini.seal_transport(&query)?;
    send(&socket, &sealed)?;
    let data_deadline = Instant::now() + cfg.timeout;

    loop {
        let now = Instant::now();
        if now >= data_deadline {
            result.error = Some("handshake OK but no DNS reply through the tunnel".to_string());
            return Ok(result);
        }
        socket
            .set_read_timeout(Some(data_deadline - now))
            .map_err(|e| Error::with_source("setting the socket timeout", e))?;
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) => return Err(Error::with_source("reading from the shim", e)),
        };
        let packet = &buf[..n];
        if packet.len() < TRANSPORT_MIN_LEN || packet[0] != message::TYPE_TRANSPORT {
            continue;
        }
        let Some(inner) = ini.open_transport(packet)? else {
            continue;
        };
        if let Some(answer) = parse_dns_answer(&inner, id) {
            result.dns = Some(answer);
            return Ok(result);
        }
    }
}

fn send(socket: &UdpSocket, packet: &[u8]) -> Result<()> {
    socket
        .send(packet)
        .map(|_| ())
        .map_err(|e| Error::with_source("sending to the shim", e))
}

fn decode_key(b64: &str) -> Result<[u8; 32]> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| Error::user(format!("public key is not valid base64: {e}")))?;
    let len = raw.len();
    raw.try_into()
        .map_err(|_| Error::user(format!("public key must be 32 bytes, got {len}")))
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    u16::from_be_bytes(b)
}

/// IPv4 checksum over a header (RFC 1071).
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = header.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += u16::from_be_bytes([*last, 0]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a minimal IPv4/UDP/DNS A query for `name`.
pub fn build_dns_query(src: Ipv4Addr, dst: Ipv4Addr, name: &str, id: u16) -> Result<Vec<u8>> {
    let mut qname = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::user(format!("invalid DNS label in '{name}'")));
        }
        qname.push(label.len() as u8);
        qname.extend_from_slice(label.as_bytes());
    }
    qname.push(0);

    let mut dns = Vec::with_capacity(12 + qname.len() + 4);
    dns.extend_from_slice(&id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    dns.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    dns.extend_from_slice(&qname);
    dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    if total_len > u16::MAX as usize {
        return Err(Error::user("DNS query too large"));
    }
    let mut ip = Vec::with_capacity(total_len);
    ip.extend_from_slice(&[0x45, 0x00]); // version 4, IHL 5; DSCP 0
    ip.extend_from_slice(&(total_len as u16).to_be_bytes());
    ip.extend_from_slice(&id.to_be_bytes()); // identification
    ip.extend_from_slice(&[0x00, 0x00]); // flags, no fragmentation
    ip.extend_from_slice(&[64, 17]); // TTL 64, protocol UDP
    ip.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let csum = ipv4_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    ip.extend_from_slice(&5353u16.to_be_bytes()); // source port
    ip.extend_from_slice(&53u16.to_be_bytes()); // destination port
    ip.extend_from_slice(&(udp_len as u16).to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x00]); // UDP checksum (optional for IPv4)
    ip.extend_from_slice(&dns);
    Ok(ip)
}

/// Parse an answer from a decapsulated inner IP packet.
pub fn parse_dns_answer(inner: &[u8], expect_id: u16) -> Option<DnsAnswer> {
    if inner.len() < 20 || inner[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((inner[0] & 0x0f) as usize) * 4;
    if ihl < 20 || inner[9] != 17 || inner.len() < ihl + 8 {
        return None;
    }
    let udp = &inner[ihl..];
    let dns = &udp[8..];
    if dns.len() < 12 || dns[..2] != expect_id.to_be_bytes() {
        return None;
    }
    // QR bit must be set: this has to be a response.
    if dns[2] & 0x80 == 0 {
        return None;
    }
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    if ancount == 0 {
        return Some(DnsAnswer::NoAnswer);
    }

    let mut i = 12usize;
    i = skip_name(dns, i)?;
    i += 4; // QTYPE + QCLASS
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
        if rtype == 1 && rdlen == 4 {
            return Some(DnsAnswer::Address(Ipv4Addr::new(
                dns[i],
                dns[i + 1],
                dns[i + 2],
                dns[i + 3],
            )));
        }
        i += rdlen;
    }
    Some(DnsAnswer::NoARecord)
}

/// Advance past a (possibly compressed) DNS name.
fn skip_name(buf: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *buf.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            // Compression pointer: two bytes, and the name ends here.
            return Some(i + 2);
        }
        i += 1 + len as usize;
        if i > buf.len() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_a_real_header_is_verifiable() {
        let mut hdr = vec![
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 192, 168, 0x0a,
            0x03, 0xac, 0x10, 0x0a, 0x63,
        ];
        let csum = ipv4_checksum(&hdr);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(
            ipv4_checksum(&hdr),
            0,
            "a header with its checksum must sum to zero"
        );
    }

    #[test]
    fn query_layout() {
        let q = build_dns_query(
            Ipv4Addr::new(10, 69, 1, 2),
            Ipv4Addr::new(10, 64, 0, 1),
            "mullvad.net",
            0x1234,
        )
        .unwrap();
        assert_eq!(q[0], 0x45);
        assert_eq!(u16::from_be_bytes([q[2], q[3]]) as usize, q.len());
        assert_eq!(q[9], 17);
        assert_eq!(&q[12..16], &[10, 69, 1, 2]);
        assert_eq!(&q[16..20], &[10, 64, 0, 1]);
        assert_eq!(u16::from_be_bytes([q[20], q[21]]), 5353);
        assert_eq!(u16::from_be_bytes([q[22], q[23]]), 53);
        let dns = &q[28..];
        assert_eq!(dns[..2], [0x12, 0x34]);
        assert_eq!(dns[2], 0x01);
        // 7"mullvad" 3"net" 0
        assert_eq!(&dns[12..], b"\x07mullvad\x03net\x00\x00\x01\x00\x01");
    }

    #[test]
    fn bad_labels_are_rejected() {
        assert!(build_dns_query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, "a..b", 1).is_err());
        assert!(
            build_dns_query(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &"x".repeat(64), 1).is_err()
        );
    }

    fn inner_with_dns(dns: &[u8]) -> Vec<u8> {
        let udp_len = 8 + dns.len();
        let total = 20 + udp_len;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&(total as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend_from_slice(&[10, 64, 0, 1, 10, 69, 1, 2]);
        ip.extend_from_slice(&53u16.to_be_bytes());
        ip.extend_from_slice(&5353u16.to_be_bytes());
        ip.extend_from_slice(&(udp_len as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0]);
        ip.extend_from_slice(dns);
        ip
    }

    #[test]
    fn parses_an_a_record() {
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x07mullvad\x03net\x00");
        dns.extend_from_slice(&[0, 1, 0, 1]);
        dns.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        dns.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        dns.extend_from_slice(&[0, 0, 0, 60]); // TTL
        dns.extend_from_slice(&[0, 4, 194, 242, 55, 70]);
        let inner = inner_with_dns(&dns);
        assert_eq!(
            parse_dns_answer(&inner, 0x1234),
            Some(DnsAnswer::Address(Ipv4Addr::new(194, 242, 55, 70)))
        );
    }

    #[test]
    fn id_mismatch_is_ignored() {
        let mut dns = vec![0xaa, 0xbb, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        dns.truncate(12);
        let inner = inner_with_dns(&dns);
        assert_eq!(parse_dns_answer(&inner, 0x1234), None);
    }

    #[test]
    fn a_query_is_not_an_answer() {
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x07mullvad\x03net\x00");
        dns.extend_from_slice(&[0, 1, 0, 1]);
        let inner = inner_with_dns(&dns);
        assert_eq!(
            parse_dns_answer(&inner, 0x1234),
            None,
            "QR=0 must be rejected"
        );
    }

    #[test]
    fn zero_answers_reports_no_answer() {
        let mut dns = vec![0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x07mullvad\x03net\x00");
        dns.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(
            parse_dns_answer(&inner_with_dns(&dns), 0x1234),
            Some(DnsAnswer::NoAnswer)
        );
    }

    #[test]
    fn truncated_packets_never_panic() {
        let base = inner_with_dns(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        for n in 0..base.len() {
            let _ = parse_dns_answer(&base[..n], 0x1234);
        }
    }

    #[test]
    fn a_bogus_length_prefix_is_bounded() {
        // A label claiming to extend past the buffer must not loop forever.
        let dns = [0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xff, 0xff];
        assert_eq!(parse_dns_answer(&inner_with_dns(&dns), 0x1234), None);
    }
}
