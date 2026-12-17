//! Networking helpers shared by the probe and the shim.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Parse `host:port`, accepting a bare IPv6 literal in brackets.
pub fn parse_socket_addr(input: &str) -> Option<SocketAddr> {
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Some(addr);
    }
    // `127.0.0.1:51820` parses above; `[::1]:51820` too. Accept a bare IP with a
    // default port only when the caller already knows the port, so this function
    // stays strict.
    None
}

/// True for addresses that must never be dialled as a relay endpoint.
pub fn is_unroutable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_loopback()
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast() || v6.is_loopback(),
    }
}

/// `1.2.3.4/32` from an address.
pub fn host_route(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub fn v6(s: &str) -> Option<IpAddr> {
    s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v4_and_bracketed_v6() {
        assert!(parse_socket_addr("127.0.0.1:51820").is_some());
        assert!(parse_socket_addr("[::1]:51820").is_some());
        assert!(parse_socket_addr("127.0.0.1").is_none());
    }

    #[test]
    fn loopback_and_multicast_are_unroutable_as_relays() {
        assert!(is_unroutable(v4(127, 0, 0, 1)));
        assert!(is_unroutable(v4(224, 0, 0, 1)));
        assert!(!is_unroutable(v4(176, 125, 235, 72)));
    }

    #[test]
    fn host_route_is_a_single_host_cidr() {
        assert_eq!(host_route(v4(1, 2, 3, 4)), "1.2.3.4/32");
        assert_eq!(host_route(v6("::1").unwrap()), "::1/128");
    }
}
