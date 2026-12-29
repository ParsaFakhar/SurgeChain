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

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::{Error, Result, VERSION};

pub mod health;
pub mod udp;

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

/// A local TCP listener that forwards every connection through an HTTP
/// CONNECT proxy to ONE fixed target. reqwest supports one proxy per client
/// and cannot chain them (seanmonstar/reqwest#2947), so the SOCKS5-over-
/// CONNECT chain the data plane already uses (Surge → Mullvad → NodeMaven)
/// is built by hand here for the tool's own probes: reqwest speaks socks5h
/// to this listener, the bytes ride `CONNECT host:port` through Surge's
/// 6152 listener, and Surge sends them out via Mullvad. A non-2xx CONNECT
/// answer drops the client connection, so reqwest sees a transport failure,
/// never a fake tunnel. Dropping the forwarder stops the accept loop; pipe
/// threads exit on the stop flag or when either side closes.
pub struct ConnectForwarder {
    local: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<std::thread::JoinHandle<()>>,
}

/// Poll tick for the nonblocking accept loop and the pipe read timeouts:
/// bounds how long Drop waits for the threads.
const FORWARDER_TICK: Duration = Duration::from_millis(100);
/// Budget for the upstream CONNECT exchange (local listener; generous).
const CONNECT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// A CONNECT response head is a few hundred bytes; more is not a proxy.
const MAX_CONNECT_HEAD: usize = 8192;

impl ConnectForwarder {
    /// `upstream` is the HTTP CONNECT proxy (Surge's 127.0.0.1:6152);
    /// `target` is the fixed `host:port` every connection is sent to.
    pub fn spawn(upstream: SocketAddr, target: &str) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| Error::with_source("cannot bind the CONNECT forwarder", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| Error::with_source("cannot poll the CONNECT forwarder", e))?;
        let local = listener
            .local_addr()
            .map_err(|e| Error::with_source("cannot address the CONNECT forwarder", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let target = target.to_string();
        let accept = std::thread::Builder::new()
            .name("connect-forwarder".into())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let conn_flag = Arc::clone(&flag);
                            let target = target.clone();
                            let _ = std::thread::Builder::new()
                                .name("connect-forwarder-conn".into())
                                .spawn(move || forward_one(stream, upstream, &target, conn_flag));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(FORWARDER_TICK);
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| Error::with_source("cannot start the CONNECT forwarder", e))?;
        Ok(Self {
            local,
            stop,
            accept: Some(accept),
        })
    }

    /// The local address reqwest should use as its socks5h proxy.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn port(&self) -> u16 {
        self.local.port()
    }
}

impl Drop for ConnectForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

/// One client connection: CONNECT through the upstream, then pipe bytes.
/// Every early return closes the client socket — the honest failure signal.
fn forward_one(mut local: TcpStream, upstream: SocketAddr, target: &str, stop: Arc<AtomicBool>) {
    let Ok(mut up) = TcpStream::connect_timeout(&upstream, Duration::from_secs(5)) else {
        return;
    };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    if up.write_all(req.as_bytes()).is_err() {
        return;
    }
    if up.set_read_timeout(Some(FORWARDER_TICK)).is_err() {
        return;
    }
    let deadline = std::time::Instant::now() + CONNECT_HEAD_TIMEOUT;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if stop.load(Ordering::Relaxed) || std::time::Instant::now() > deadline {
            return;
        }
        match up.read(&mut b) {
            Ok(0) => return,
            Ok(_) => {
                head.push(b[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > MAX_CONNECT_HEAD {
                    return;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => return,
        }
    }
    let established = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .is_some_and(|c| (200..300).contains(&c));
    if !established {
        return;
    }
    let (Ok(mut local_up), Ok(mut up_down)) = (local.try_clone(), up.try_clone()) else {
        return;
    };
    if local.set_read_timeout(Some(FORWARDER_TICK)).is_err()
        || up_down.set_read_timeout(Some(FORWARDER_TICK)).is_err()
    {
        return;
    }
    let up_flag = Arc::clone(&stop);
    let Ok(h) = std::thread::Builder::new()
        .name("connect-forwarder-up".into())
        .spawn(move || pipe(&mut local_up, &mut up_down, &up_flag))
    else {
        return;
    };
    pipe(&mut up, &mut local, &stop);
    let _ = h.join();
}

/// Copy until EOF, error or stop; then half-close so the other direction
/// sees EOF too and both threads exit.
fn pipe(r: &mut TcpStream, w: &mut TcpStream, stop: &AtomicBool) {
    let mut buf = [0u8; 16 * 1024];
    while !stop.load(Ordering::Relaxed) {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = w.shutdown(std::net::Shutdown::Write);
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
    fn forwarder_closes_the_client_when_the_upstream_is_dead() {
        // Bind then drop: a fast, deterministic "connection refused".
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        let f = ConnectForwarder::spawn(dead, "example.com:443").unwrap();
        let mut s = TcpStream::connect(f.local_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 1];
        // EOF, not a fake tunnel: the transport failure must reach reqwest.
        assert_eq!(s.read(&mut b).unwrap(), 0);
    }

    #[test]
    fn dropping_the_forwarder_stops_the_accept_loop_and_frees_the_port() {
        let f = ConnectForwarder::spawn("127.0.0.1:1".parse().unwrap(), "example.com:443").unwrap();
        let addr = f.local_addr();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok());
        drop(f);
        // The listener is gone: the same port can be bound again.
        assert!(TcpListener::bind(addr).is_ok());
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
