//! The two layers every command stands on: **can a name be resolved**, and
//! **can a socket be opened**. Kept apart on purpose.
//!
//! Field report, 2026-12-24 09:12: the Mullvad app had been switched on but
//! had not finished connecting, so macOS resolved *nothing* - the app's kill
//! switch points the resolver at 10.64.0.1, a name server that only answers
//! inside its tunnel. `doctor --network` then printed "api.mullvad.net is
//! unreachable" three times, for three different reasons, and the user was
//! sent chasing the API when the machine simply had no DNS. `setup` did the
//! same and failed four steps later.
//!
//! Everything here is read-only and side-effect free.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// One name, resolved (or not) by the system resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub host: String,
    pub addrs: Vec<IpAddr>,
    pub error: Option<String>,
    pub ms: u128,
}

impl Resolved {
    pub fn ok(&self) -> bool {
        self.error.is_none() && !self.addrs.is_empty()
    }

    /// One printable line for `doctor --network`.
    pub fn summary(&self) -> String {
        let right = match &self.error {
            Some(e) => format!("fail {:>6} ms  {e}", self.ms),
            None => format!(
                "ok   {:>6} ms  {}",
                self.ms,
                self.addrs
                    .iter()
                    .take(2)
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        format!("{:<24} {right}", self.host)
    }
}

/// Resolve `host` through the system resolver. There is no timeout knob for
/// `getaddrinfo`; a broken resolver costs the OS's own limit (~5 s).
pub fn resolve(host: &str, port: u16) -> Resolved {
    let started = Instant::now();
    match (host, port).to_socket_addrs() {
        Ok(it) => {
            let mut addrs: Vec<IpAddr> = it.map(|s| s.ip()).collect();
            addrs.dedup();
            Resolved {
                host: host.to_string(),
                addrs,
                error: None,
                ms: started.elapsed().as_millis(),
            }
        }
        Err(e) => Resolved {
            host: host.to_string(),
            addrs: Vec::new(),
            error: Some(e.to_string()),
            ms: started.elapsed().as_millis(),
        },
    }
}

/// DNS-free reachability: a TCP handshake to a literal address. This is the
/// check that separates "no internet" from "DNS only".
pub fn tcp_ok(ip: &str, port: u16, timeout: Duration) -> Result<u128, String> {
    let sa: SocketAddr = format!("{ip}:{port}")
        .parse()
        .map_err(|e| format!("bad address: {e}"))?;
    let started = Instant::now();
    match TcpStream::connect_timeout(&sa, timeout) {
        Ok(_) => Ok(started.elapsed().as_millis()),
        Err(e) => Err(format!("{} ms  {e}", started.elapsed().as_millis())),
    }
}

/// The name servers the system would try, best effort. On macOS
/// `/etc/resolv.conf` is a leftover - `scutil --dns` is the real list.
pub fn resolvers() -> Vec<String> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = std::process::Command::new("scutil").arg("--dns").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let found = parse_scutil(&text);
            if !found.is_empty() {
                return found;
            }
        }
    }
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(text) => parse_resolv_conf(&text),
        Err(_) => Vec::new(),
    }
}

/// `nameserver[0] : 10.64.0.1` lines, deduplicated, in order.
pub fn parse_scutil(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("nameserver[") {
            continue;
        }
        if let Some((_, v)) = line.split_once(':') {
            let v = v.trim();
            if !v.is_empty() && !out.iter().any(|x| x == v) {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// `nameserver 1.1.1.1` lines, comments stripped.
pub fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let v = rest.trim();
            if !v.is_empty() && !out.iter().any(|x| x == v) {
                out.push(v.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scutil_nameservers_are_deduplicated_in_order() {
        let text = "DNS configuration\n\nresolver #1\n  nameserver[0] : 10.64.0.1\n  nameserver[1] : 1.1.1.1\nresolver #2\n  nameserver[0] : 10.64.0.1\n";
        assert_eq!(parse_scutil(text), vec!["10.64.0.1", "1.1.1.1"]);
    }

    #[test]
    fn resolv_conf_ignores_comments_and_duplicates() {
        let text = "# generated\nnameserver 10.64.0.1\nnameserver 9.9.9.9  # backup\nnameserver 10.64.0.1\n";
        assert_eq!(parse_resolv_conf(text), vec!["10.64.0.1", "9.9.9.9"]);
    }

    #[test]
    fn a_literal_address_is_a_connect_error_not_a_panic() {
        // 192.0.2.0/24 is TEST-NET-1: never routable, so this is a failure.
        let r = tcp_ok("192.0.2.1", 9, Duration::from_millis(50));
        assert!(r.is_err());
        assert!(tcp_ok("not-an-ip", 9, Duration::from_millis(50)).is_err());
    }

    #[test]
    fn resolved_summary_says_fail_with_the_reason() {
        let r = Resolved {
            host: "api.mullvad.net".into(),
            addrs: Vec::new(),
            error: Some("nodename nor servname provided".into()),
            ms: 3,
        };
        assert!(!r.ok());
        let s = r.summary();
        assert!(s.starts_with("api.mullvad.net"));
        assert!(s.contains("fail"));
        assert!(s.contains("nodename"));
    }
}
