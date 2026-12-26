//! Shared HTTP client construction (reqwest, blocking, rustls).
//!
//! Replaces the Python hand-written HTTP/1.1 + CONNECT + SOCKS5 stack
//! (`http_json` / `_tunnel_connect` / `_socks5_connect`). Behaviour preserved:
//!
//! * a scheme-less `--api-proxy` value defaults to `http://` (Python
//!   `_tunnel_connect`), with Python's default ports: 8080 for HTTP(S)
//!   proxies, 1080 for SOCKS;
//! * SOCKS proxies resolve the target hostname remotely (`socks5h`), matching
//!   Python's ATYP=domain behaviour and keeping DNS off the local resolver;
//! * 30 s default timeout, `surgechain/{VERSION}` User-Agent.
//!
//! Deliberate differences (recorded in CHANGELOG): reqwest pools connections
//! instead of `Connection: close`, and redirects are NOT followed (the Python
//! client did not follow them either; the API does not redirect).

use std::time::Duration;

use crate::{Error, Result, VERSION};

pub mod health;

/// Python `http_json(..., timeout=30.0)`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound the TCP connect phase so a blackholed IP fails fast instead of
/// stalling ~75 s until macOS kills the unanswered SYN (os error 60, field
/// report 2026-12-26). hyper-util divides this by the number of resolved
/// addresses, so each address gets a share and the next one is tried. Kept
/// well below [`DEFAULT_TIMEOUT`] and the 90 s relay body timeout so a dead
/// connect — not the body read — is what surfaces first.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Normalize a user-supplied proxy URL the way Python's `_tunnel_connect` did.
///
/// * no `://` anywhere -> prepend `http://`
/// * `socks5` / `socks` -> `socks5h` (remote DNS; Python sent the hostname)
/// * missing port -> 8080 (http/https) or 1080 (socks), as in Python
/// * any other scheme -> user error (Python raised `ValueError`)
pub fn normalize_proxy_url(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::user("empty proxy URL"));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let mut url = reqwest::Url::parse(&with_scheme)
        .map_err(|e| Error::user(format!("invalid proxy URL '{trimmed}': {e}")))?;
    let scheme = url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "http" | "https" => {
            if url.port().is_none() {
                url.set_port(Some(8080))
                    .map_err(|_| Error::user(format!("invalid proxy URL '{trimmed}'")))?;
            }
        }
        "socks5" | "socks" | "socks5h" => {
            url.set_scheme("socks5h")
                .map_err(|_| Error::user(format!("invalid proxy URL '{trimmed}'")))?;
            if url.port().is_none() {
                url.set_port(Some(1080))
                    .map_err(|_| Error::user(format!("invalid proxy URL '{trimmed}'")))?;
            }
        }
        other => {
            return Err(Error::user(format!("unsupported proxy scheme: {other}")));
        }
    }
    Ok(url.to_string())
}

/// Build the shared client. `proxy` is a user-supplied URL (normalized here).
pub fn client(proxy: Option<&str>, timeout: Duration) -> Result<reqwest::blocking::Client> {
    let proxy = match proxy {
        Some(p) => Some(
            reqwest::Proxy::all(normalize_proxy_url(p)?)
                .map_err(|e| Error::with_source("invalid proxy configuration", e))?,
        ),
        None => None,
    };
    build(proxy, timeout, CONNECT_TIMEOUT)
}

/// Same, with SOCKS5/HTTP proxy credentials. Credentials go through
/// `basic_auth`, never into the URL, so they cannot leak via error text.
pub fn client_with_auth(
    proxy_url: &str,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<reqwest::blocking::Client> {
    let proxy = reqwest::Proxy::all(normalize_proxy_url(proxy_url)?)
        .map_err(|e| Error::with_source("invalid proxy configuration", e))?
        .basic_auth(username, password);
    build(Some(proxy), timeout, CONNECT_TIMEOUT)
}

fn build(
    proxy: Option<reqwest::Proxy>,
    timeout: Duration,
    connect_timeout: Duration,
) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent(format!("surgechain/{VERSION}"))
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(p) = proxy {
        builder = builder.proxy(p);
    }
    builder
        .build()
        .map_err(|e| Error::with_source("cannot build HTTP client", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(s: &str) -> reqwest::Url {
        reqwest::Url::parse(&normalize_proxy_url(s).unwrap()).unwrap()
    }

    #[test]
    fn schemeless_defaults_to_http_with_python_port() {
        let u = norm("127.0.0.1");
        assert_eq!(u.scheme(), "http");
        assert_eq!(u.port(), Some(8080));
        let u = norm("127.0.0.1:6152");
        assert_eq!(u.scheme(), "http");
        assert_eq!(u.port(), Some(6152));
    }

    #[test]
    fn socks_becomes_socks5h_remote_dns() {
        for s in ["socks5://h", "socks://h", "socks5h://h"] {
            let u = norm(s);
            assert_eq!(u.scheme(), "socks5h", "{s}");
            assert_eq!(u.port(), Some(1080), "{s}");
        }
        let u = norm("socks5://h:1081");
        assert_eq!(u.port(), Some(1081));
    }

    #[test]
    fn credentials_and_explicit_ports_survive() {
        let u = norm("http://user:pass@127.0.0.1:8888");
        assert_eq!(u.username(), "user");
        assert_eq!(u.password(), Some("pass"));
        assert_eq!(u.port(), Some(8888));
    }

    #[test]
    fn unsupported_scheme_and_empty_are_user_errors() {
        for s in ["ftp://h", "socks4://h", "", "   "] {
            let e = normalize_proxy_url(s).unwrap_err();
            assert!(e.is_user_error(), "{s}: {e}");
        }
    }

    #[test]
    fn client_builds_without_network() {
        assert!(client(None, DEFAULT_TIMEOUT).is_ok());
        assert!(client(Some("127.0.0.1:6152"), DEFAULT_TIMEOUT).is_ok());
        assert!(client_with_auth("socks5h://h:1080", "u", "p", DEFAULT_TIMEOUT).is_ok());
    }

    #[test]
    fn connect_timeout_is_below_the_body_timeouts() {
        // A blackholed connect must surface as a connect timeout well before
        // the 30 s default / 90 s relay body timeout (field report: ~75 s,
        // os error 60). The shared client uses exactly this constant.
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
        assert!(CONNECT_TIMEOUT < DEFAULT_TIMEOUT);
    }

    #[test]
    fn build_applies_connect_timeout_to_a_blackholed_ip() {
        // 192.0.2.0/24 (TEST-NET-1) is never routable: the SYN gets no reply
        // (blackhole) or an immediate unreachable error. With a 400 ms
        // connect_timeout and a 30 s overall timeout, the connect must give
        // up in well under 5 s — proving build() wires connect_timeout through
        // (without it the 30 s overall timeout would be the bound).
        let c = build(None, Duration::from_secs(30), Duration::from_millis(400)).unwrap();
        let started = std::time::Instant::now();
        let err = c.get("http://192.0.2.1:443/").send().unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "connect_timeout did not bound the connect: {elapsed:?}"
        );
        assert!(err.is_timeout() || err.is_connect(), "{err}");
    }
}
