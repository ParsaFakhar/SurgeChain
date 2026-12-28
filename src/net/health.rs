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
            None => {
                let line = format!(
                    "ok   {:>6} ms  {}",
                    self.ms,
                    self.addrs
                        .iter()
                        .take(2)
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                if self.addrs.iter().any(is_reserved) {
                    format!("{line}  !! RESERVED/PRIVATE — a hijacked answer, not the real host")
                } else {
                    line
                }
            }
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

// ── Deep probe (slice 33) ───────────────────────────────────────────────────
//
// Field report 2026-12-26: `setup` failed with
//   client error (Connect): tcp connect error: Operation timed out (os error 60)
// on a network where NodeMaven worked. "unreachable" is not a diagnosis:
// a poisoned DNS answer, an IP block, an SNI filter and a broken IPv6 path
// all end in the same error, and each needs a different fix. The probe below
// separates them by asking the same question three ways, then letting
// [`verdict`] draw the conclusion from what was actually observed.
//
// Everything here is read-only and side-effect free (unauthenticated GETs).

/// The name every probe on this page is about.
pub const API_HOST: &str = "api.mullvad.net";

/// How long one literal-address TCP probe may take.
pub const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one forced-address HTTPS probe may take. The connect phase is
/// additionally capped by `net::CONNECT_TIMEOUT` (10 s), so a blackholed
/// address fails there and not in the header wait.
pub const HTTPS_PROBE_TIMEOUT: Duration = Duration::from_secs(12);

/// Cloudflare's JSON DoH endpoint. Google's `https://dns.google/resolve` has
/// the same response shape (HANDOFF/SOURCES.md row 26, confirmed live).
pub const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// Which address family an answer belongs to. Kept explicit because the
/// field error could not tell "IPv6 broken" from "poisoned".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: &IpAddr) -> Family {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Family::V4 => "v4",
            Family::V6 => "v6",
        }
    }
}

/// One plain `getaddrinfo` family of the system answer, split out: a name
/// with an AAAA that blackholes looks exactly like a poisoned name until the
/// two families are probed apart (api.mullvad.net has no AAAA, measured
/// 2026-12-26, so a v6 failure would have to come from somewhere else).
pub fn split_by_family(addrs: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
    (
        addrs.iter().filter(|a| a.is_ipv4()).copied().collect(),
        addrs.iter().filter(|a| a.is_ipv6()).copied().collect(),
    )
}

/// An address a PUBLIC name (like api.mullvad.net) can never legitimately
/// resolve to: private, loopback, link-local, CGNAT, unspecified/broadcast
/// or documentation space (v6: ULA, link-local, loopback, documentation).
/// A system answer inside these ranges is a HIJACK — a hosts-file entry or
/// a poisoned resolver answer — not a routing problem. Field report
/// 2026-12-28: api.mullvad.net → 10.10.34.36 (RFC1918), ~75 s blackhole,
/// os error 60; the real answer is 45.83.223.193 (SOURCES, run 20).
pub fn is_reserved(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                // 100.64/10 CGNAT; Ipv4Addr::is_shared is still unstable.
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40)
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

/// Record types the trusted view asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DohKind {
    A,
    Aaaa,
}

impl DohKind {
    pub fn qtype(self) -> u16 {
        match self {
            DohKind::A => 1,
            DohKind::Aaaa => 28,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DohKind::A => "A",
            DohKind::Aaaa => "AAAA",
        }
    }
}

/// One DoH answer, already parsed. `status` is the DNS `Status` field (0 =
/// NOERROR, 3 = NXDOMAIN) — an answer, not a transport failure. `error` is
/// set when the query itself did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohAnswer {
    pub kind: DohKind,
    pub status: u16,
    pub addrs: Vec<IpAddr>,
    pub ttl: Option<u32>,
    pub ms: u128,
    pub error: Option<String>,
}

impl DohAnswer {
    pub fn ok(&self) -> bool {
        self.error.is_none()
    }
}

/// Parse a DoH JSON body:
/// `{"Status":0,"Answer":[{"name":…,"type":1,"TTL":60,"data":"45.83.223.193"}]}`
/// `type` 1 = A, 28 = AAAA; anything else (CNAME, the SOA in Authority) is
/// skipped. Returns (DNS status, addresses, smallest TTL).
pub fn parse_doh_json(
    body: &str,
    kind: DohKind,
) -> std::result::Result<(u16, Vec<IpAddr>, Option<u32>), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("DoH body is not JSON: {e}"))?;
    let status = v
        .get("Status")
        .and_then(|s| s.as_u64())
        .unwrap_or(0)
        .min(u16::MAX as u64) as u16;
    let want = kind.qtype() as u64;
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut ttl: Option<u32> = None;
    if let Some(list) = v.get("Answer").and_then(|a| a.as_array()) {
        for ans in list {
            if ans.get("type").and_then(|t| t.as_u64()) != Some(want) {
                continue;
            }
            let Some(data) = ans.get("data").and_then(|d| d.as_str()) else {
                continue;
            };
            let Ok(ip) = data.trim().parse::<IpAddr>() else {
                continue;
            };
            if !addrs.contains(&ip) {
                addrs.push(ip);
            }
            if let Some(t) = ans.get("TTL").and_then(|t| t.as_u64()) {
                let t = t.min(u32::MAX as u64) as u32;
                ttl = Some(ttl.map_or(t, |m| m.min(t)));
            }
        }
    }
    Ok((status, addrs, ttl))
}

/// `GET {endpoint}?name=<host>&type=A|AAAA` with `accept: application/dns-json`.
pub fn doh_url(endpoint: &str, host: &str, kind: DohKind) -> String {
    format!("{endpoint}?name={host}&type={}", kind.label())
}

/// Ask `endpoint` (a Cloudflare-shaped DoH JSON API) for `host`.
/// `client` is built by the caller: through NodeMaven when credentials exist
/// — the local resolver is what is under suspicion — else direct.
pub fn doh_query(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    host: &str,
    kind: DohKind,
) -> DohAnswer {
    let started = Instant::now();
    let url = doh_url(endpoint, host, kind);
    let fail = |error: String, ms: u128| DohAnswer {
        kind,
        status: 0,
        addrs: Vec::new(),
        ttl: None,
        ms,
        error: Some(error),
    };
    let resp = match client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/dns-json")
        .send()
    {
        Ok(r) => r,
        Err(e) => return fail(chain_text(&e), started.elapsed().as_millis()),
    };
    let code = resp.status();
    let body = match resp.text() {
        Ok(t) => t,
        Err(e) => return fail(chain_text(&e), started.elapsed().as_millis()),
    };
    if !code.is_success() {
        return fail(
            format!("HTTP {} from the DoH endpoint", code.as_u16()),
            started.elapsed().as_millis(),
        );
    }
    match parse_doh_json(&body, kind) {
        Ok((status, addrs, ttl)) => DohAnswer {
            kind,
            status,
            addrs,
            ttl,
            ms: started.elapsed().as_millis(),
            error: None,
        },
        Err(e) => fail(e, started.elapsed().as_millis()),
    }
}

/// Where a request died, read off its whole error chain. Ordered checks so a
/// cause is never mis-attributed: `error decoding response body` (body) is
/// tested before a bare `timed out`, `tcp connect error` (connect) before
/// the generic `client error (Connect)` — which, without it, means the TCP
/// connect worked and the TLS handshake is what stalled (the probe gives the
/// connect phase a shorter budget than the request, so the two timeouts are
/// told apart — measured against a local stalling listener, 2026-12-29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// An HTTP status came back: name, handshake and request all worked.
    Done,
    Dns,
    Connect,
    Tls,
    Headers,
    Body,
    Other,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Phase::Done => "done",
            Phase::Dns => "dns",
            Phase::Connect => "connect",
            Phase::Tls => "tls",
            Phase::Headers => "headers",
            Phase::Body => "body",
            Phase::Other => "other",
        }
    }

    /// How far the attempt got: the verdict names the deepest phase any
    /// address reached (a TLS death says more than a connect refusal).
    pub fn progress(self) -> u8 {
        match self {
            Phase::Dns => 0,
            Phase::Connect => 1,
            Phase::Tls => 2,
            Phase::Headers => 3,
            Phase::Body => 4,
            Phase::Other => 0,
            Phase::Done => 5,
        }
    }
}

/// Classify a reqwest/io error text into the layer that produced it.
pub fn phase_of(message: &str) -> Phase {
    let m = message.to_ascii_lowercase();
    // DNS: the name never became an address.
    if m.contains("dns error")
        || m.contains("failed to lookup address information")
        || m.contains("nodename nor servname")
        || m.contains("name or service not known")
        || m.contains("no such host")
    {
        return Phase::Dns;
    }
    // Connect: the SYN was refused, reset or blackholed (os error 60).
    if m.contains("tcp connect error")
        || m.contains("connection refused")
        || m.contains("connection reset")
        || m.contains("network is unreachable")
        || m.contains("no route to host")
    {
        return Phase::Connect;
    }
    // TLS: reached the peer, died in the handshake (SNI filtering, a
    // captive portal, a cert that is not Mullvad's).
    if m.contains("tls")
        || m.contains("certificate")
        || m.contains("handshake")
        || m.contains("invalid peer")
        || m.contains("unknown ca")
        || m.contains("unexpected eof")
        || m.contains("corrupt message")
        || m.contains("peer sent no")
        || m.contains("illegal sni")
        || m.contains("ssl")
    {
        return Phase::Tls;
    }
    // The connector reports a TLS-level failure as `client error (Connect)`
    // with no `tcp connect error` under it: the TCP connect worked, the
    // handshake is what stalled (the probe caps the connect below the total
    // timeout so this case surfaces as a connect-phase timeout, not a bare
    // one).
    if m.contains("client error (connect)") {
        return Phase::Tls;
    }
    // Body: headers arrived, the body did not finish.
    if m.contains("decoding response body")
        || m.contains("response body error")
        || m.contains("body error")
    {
        return Phase::Body;
    }
    // Headers: connected and sent, the response never came.
    if m.contains("timed out") || m.contains("timeout") {
        return Phase::Headers;
    }
    Phase::Other
}

/// `a: b: c` for a whole `source()` chain — reqwest's Display stops at
/// "error sending request for url (…)" and the culprit is the last cause.
fn chain_text(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = String::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    let mut depth = 0;
    while let Some(x) = cur {
        let text = x.to_string();
        if !text.is_empty() && !out.contains(&text) {
            if !out.is_empty() {
                out.push_str(": ");
            }
            out.push_str(&text);
        }
        depth += 1;
        if depth >= 8 {
            break;
        }
        cur = x.source();
    }
    out
}

/// What a forced-address HTTPS probe saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsProbe {
    /// HTTP status when the request got that far.
    pub status: Option<u16>,
    pub ms: u128,
    /// Where it died; [`Phase::Done`] when `status` is set.
    pub phase: Phase,
    pub body_bytes: usize,
    pub range_honored: bool,
    /// The last cause in one line. Never a secret: the probe is the
    /// unauthenticated relay-list GET.
    pub detail: String,
}

impl HttpsProbe {
    pub fn ok(&self) -> bool {
        matches!(self.status, Some(s) if (200..300).contains(&s))
    }

    /// One line for `doctor --network`: status or the phase it died in. The
    /// caller prints it after an `HTTPS ` label, so the word is not repeated.
    pub fn summary(&self) -> String {
        match self.status {
            Some(s) if self.phase != Phase::Done => {
                format!(
                    "{s}, then {} failed ({} ms): {}",
                    self.phase.label(),
                    self.ms,
                    self.detail
                )
            }
            Some(s) => {
                let range = if self.range_honored {
                    "Range honored"
                } else {
                    "Range ignored"
                };
                format!("{s} ({range}, {} B) {} ms", self.body_bytes, self.ms)
            }
            None => format!(
                "no answer — died in the {} phase after {} ms: {}",
                self.phase.label(),
                self.ms,
                self.detail
            ),
        }
    }
}

/// HTTPS `GET /app/v1/relays` with `Range: bytes=0-0` (1 byte, confirmed
/// live 2026-12-26) forced onto `ip` via reqwest `.resolve()`: the TLS name
/// and the Host header stay api.mullvad.net, only the address changes. That
/// is the probe that separates a dead address from a filtered name.
///
/// `port` exists for the tests (a local listener); the doctor passes 443.
/// The connect phase (TCP + TLS handshake) gets `net::CONNECT_TIMEOUT`,
/// which is SHORTER than `timeout` — that is what tells "the handshake
/// stalled" (`client error (Connect)`) from "the response never came" (a
/// bare timeout). See [`phase_of`].
pub fn forced_ip_probe(ip: IpAddr, port: u16, timeout: Duration) -> HttpsProbe {
    forced_ip_probe_with(ip, port, crate::net::CONNECT_TIMEOUT.min(timeout), timeout)
}

/// [`forced_ip_probe`] with an explicit connect budget: the tests need the
/// connect timeout below the total timeout while keeping both small.
pub fn forced_ip_probe_with(
    ip: IpAddr,
    port: u16,
    connect_timeout: Duration,
    timeout: Duration,
) -> HttpsProbe {
    let host = API_HOST;
    let url = if port == 443 {
        format!("https://{host}/app/v1/relays")
    } else {
        format!("https://{host}:{port}/app/v1/relays")
    };
    let client = match reqwest::blocking::Client::builder()
        .user_agent(format!("surgechain/{}", crate::VERSION))
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, SocketAddr::new(ip, port))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return HttpsProbe {
                status: None,
                ms: 0,
                phase: Phase::Other,
                body_bytes: 0,
                range_honored: false,
                detail: format!("cannot build the probe client: {e}"),
            }
        }
    };
    let started = Instant::now();
    let resp = match client
        .get(&url)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
    {
        Ok(r) => r,
        Err(e) => {
            let detail = chain_text(&e);
            return HttpsProbe {
                status: None,
                ms: started.elapsed().as_millis(),
                phase: phase_of(&detail),
                body_bytes: 0,
                range_honored: false,
                detail,
            };
        }
    };
    let code = resp.status().as_u16();
    match resp.bytes() {
        Ok(b) => HttpsProbe {
            status: Some(code),
            ms: started.elapsed().as_millis(),
            phase: Phase::Done,
            body_bytes: b.len(),
            range_honored: code == 206,
            detail: String::new(),
        },
        Err(e) => {
            let detail = chain_text(&e);
            HttpsProbe {
                status: Some(code),
                ms: started.elapsed().as_millis(),
                phase: phase_of(&detail),
                body_bytes: 0,
                range_honored: code == 206,
                detail,
            }
        }
    }
}

/// One candidate address and everything observed about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrReport {
    pub ip: IpAddr,
    /// Present in the system resolver's answer.
    pub in_system: bool,
    /// Present in the trusted (DoH) answer.
    pub in_trusted: bool,
    /// TCP connect to the literal address: `Ok(ms)` or the error text.
    pub tcp: std::result::Result<u128, String>,
    /// Forced-address HTTPS probe. `None` when it was not run: the probe is
    /// IPv4-only by design (a v6 route on the user's Mac is exactly what is
    /// suspect, so a failed v6 connect says nothing about the address).
    pub https: Option<HttpsProbe>,
}

impl AddrReport {
    pub fn family(&self) -> Family {
        Family::of(&self.ip)
    }
}

/// The deep probe's conclusion, derived ONLY from what was observed. The
/// wording lives at the call site; these are what the tests pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An address from the system answer answered HTTP 2xx: the path works.
    Works,
    /// The system answer shares no address with the trusted answer and does
    /// not work: DNS is being answered by someone else (poisoned or stale).
    /// Also returned with NO trusted view when every system address is
    /// reserved/private ([`is_reserved`]) and TCP is dead: a public name can
    /// never legitimately live there, so the answer itself is the lie.
    PoisonedDns,
    /// Answers agree (or no trusted view) and every address blackholes TCP.
    IpBlocked,
    /// TCP and TLS work; the HTTP answer is not the API's (block page).
    HttpBlocked(u16),
    /// TCP connects but the request dies after it: TLS/SNI or past it.
    Filtered(Phase),
    /// Nothing resolved at all.
    NoDns,
    /// Not enough evidence (no HTTPS result to judge).
    Unknown,
}

/// Do the system and trusted answers agree? Both sides must be non-empty;
/// a shared address is agreement, anything else is a mismatch.
pub fn answers_match(system: &[IpAddr], trusted: &[IpAddr]) -> bool {
    trusted.iter().any(|t| system.contains(t))
}

/// Draw the conclusion. Pure: same inputs, same verdict, no I/O.
pub fn verdict(system: &[IpAddr], trusted: Option<&[IpAddr]>, reports: &[AddrReport]) -> Verdict {
    if system.is_empty() {
        return Verdict::NoDns;
    }
    let mismatch = match trusted {
        Some(t) if !t.is_empty() => !answers_match(system, t),
        _ => false,
    };
    let sys: Vec<&AddrReport> = reports.iter().filter(|r| r.in_system).collect();
    let works = |r: &&AddrReport| r.https.as_ref().is_some_and(|h| h.ok());
    if sys.iter().any(works) {
        return Verdict::Works;
    }
    // A trusted address that works while none of the system's do, with the
    // two sets disjoint: the system answer is the lie.
    let trusted_works = reports
        .iter()
        .any(|r| r.in_trusted && r.https.as_ref().is_some_and(|h| h.ok()));
    if trusted_works && mismatch {
        return Verdict::PoisonedDns;
    }
    let any_tcp_ok = sys.iter().any(|r| r.tcp.is_ok());
    if !any_tcp_ok {
        // An all-reserved system answer is a hijack even with no trusted
        // view to compare against (field report 2026-12-28: 10.10.34.36).
        let all_reserved = system.iter().all(is_reserved);
        return if mismatch || all_reserved {
            Verdict::PoisonedDns
        } else {
            Verdict::IpBlocked
        };
    }
    let https: Vec<&HttpsProbe> = sys.iter().filter_map(|r| r.https.as_ref()).collect();
    if https.is_empty() {
        return Verdict::Unknown;
    }
    if let Some(h) = https
        .iter()
        .find(|h| matches!(h.status, Some(s) if !(200..300).contains(&s)))
    {
        return Verdict::HttpBlocked(h.status.unwrap_or(0));
    }
    let deepest = https
        .iter()
        .max_by_key(|h| h.phase.progress())
        .map(|h| h.phase)
        .unwrap_or(Phase::Other);
    Verdict::Filtered(deepest)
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

    // ── deep probe (slice 33) ──────────────────────────────────────────────

    /// The exact DoH JSON shape recorded in HANDOFF/SOURCES.md (live
    /// Cloudflare/Google query, 2026-12-26).
    const DOH_A: &str = r#"{"Status":0,"Answer":[
        {"name":"api.mullvad.net.","type":5,"TTL":60,"data":"other.mullvad.net."},
        {"name":"api.mullvad.net.","type":1,"TTL":60,"data":"45.83.223.193"}]}"#;

    #[test]
    fn doh_json_keeps_only_the_requested_record_type() {
        let (status, addrs, ttl) = parse_doh_json(DOH_A, DohKind::A).unwrap();
        assert_eq!(status, 0);
        assert_eq!(addrs, vec!["45.83.223.193".parse::<IpAddr>().unwrap()]);
        assert_eq!(ttl, Some(60));
        // The same body has no AAAA in it — a CNAME is not an address.
        let (_, aaaa, ttl) = parse_doh_json(DOH_A, DohKind::Aaaa).unwrap();
        assert!(aaaa.is_empty());
        assert!(ttl.is_none());
    }

    #[test]
    fn doh_json_answers_with_a_nonzero_status_and_takes_the_smallest_ttl() {
        let body = r#"{"Status":3,"Answer":[{"type":28,"TTL":90,"data":"fc00::1"},{"type":28,"TTL":30,"data":"fc00::2"}]}"#;
        let (status, addrs, ttl) = parse_doh_json(body, DohKind::Aaaa).unwrap();
        assert_eq!(status, 3); // NXDOMAIN is an answer, not a transport error
        assert_eq!(addrs.len(), 2);
        assert_eq!(ttl, Some(30));
        // No Answer key at all (NXDOMAIN) is still a legal body.
        let (status, addrs, ttl) = parse_doh_json(r#"{"Status":3}"#, DohKind::A).unwrap();
        assert_eq!(status, 3);
        assert!(addrs.is_empty() && ttl.is_none());
        assert!(parse_doh_json("not json", DohKind::A).is_err());
    }

    #[test]
    fn the_doh_url_carries_the_name_and_the_record_type() {
        let u = doh_url(DOH_ENDPOINT, API_HOST, DohKind::A);
        assert!(
            u.starts_with("https://cloudflare-dns.com/dns-query?name=api.mullvad.net"),
            "{u}"
        );
        assert!(u.ends_with("type=A"), "{u}");
        assert!(doh_url("http://127.0.0.1:1/x", API_HOST, DohKind::Aaaa).ends_with("type=AAAA"));
    }

    /// The three errors the field report actually produced, plus the two
    /// that would change the advice if they were mis-read.
    #[test]
    fn a_phase_is_read_off_the_deepest_cause() {
        // 2026-12-26 field error, verbatim.
        assert_eq!(
            phase_of(
                "error sending request for url (https://api.mullvad.net/app/v1/relays): \
                 client error (Connect): tcp connect error: Operation timed out (os error 60)"
            ),
            Phase::Connect
        );
        // The old body-read timeout must NOT be read as a connect failure.
        assert_eq!(
            phase_of("error decoding response body: operation timed out"),
            Phase::Body
        );
        // Connected, sent, no headers: bare timeout with no deeper cause.
        assert_eq!(
            phase_of("error sending request for url (https://api.mullvad.net/app/v1/relays): operation timed out"),
            Phase::Headers
        );
        // SNI filtering / captive portal: the handshake is where it dies.
        assert_eq!(
            phase_of("client error (Connect): invalid peer certificate: UnknownIssuer"),
            Phase::Tls
        );
        assert_eq!(
            phase_of(
                "dns error: failed to lookup address information: nodename nor servname provided"
            ),
            Phase::Dns
        );
        assert_eq!(phase_of("something nobody has seen yet"), Phase::Other);
    }

    fn probe(status: Option<u16>, phase: Phase) -> HttpsProbe {
        HttpsProbe {
            status,
            ms: 1,
            phase,
            body_bytes: 0,
            range_honored: status == Some(206),
            detail: String::new(),
        }
    }

    fn report(
        ip: &str,
        sys: bool,
        trusted: bool,
        tcp: bool,
        https: Option<HttpsProbe>,
    ) -> AddrReport {
        AddrReport {
            ip: ip.parse().unwrap(),
            in_system: sys,
            in_trusted: trusted,
            tcp: if tcp {
                Ok(170)
            } else {
                Err("timed out".into())
            },
            https,
        }
    }

    #[test]
    fn a_2xx_from_a_system_address_is_works() {
        let system = vec!["45.83.223.193".parse::<IpAddr>().unwrap()];
        let reports = vec![report(
            "45.83.223.193",
            true,
            true,
            true,
            Some(probe(Some(206), Phase::Done)),
        )];
        assert_eq!(verdict(&system, Some(&system), &reports), Verdict::Works);
    }

    #[test]
    fn a_disjoint_answer_that_works_only_on_the_trusted_side_is_poisoned() {
        let system = vec!["10.9.9.9".parse::<IpAddr>().unwrap()];
        let trusted = vec!["45.83.223.193".parse::<IpAddr>().unwrap()];
        let reports = vec![
            report(
                "10.9.9.9",
                true,
                false,
                false,
                Some(probe(None, Phase::Connect)),
            ),
            report(
                "45.83.223.193",
                false,
                true,
                true,
                Some(probe(Some(206), Phase::Done)),
            ),
        ];
        assert_eq!(
            verdict(&system, Some(&trusted), &reports),
            Verdict::PoisonedDns
        );
        // Disjoint AND nothing worked, system TCP dead -> still the answer is wrong.
        let dead = vec![report(
            "10.9.9.9",
            true,
            false,
            false,
            Some(probe(None, Phase::Connect)),
        )];
        assert_eq!(
            verdict(&system, Some(&trusted), &dead),
            Verdict::PoisonedDns
        );
    }

    #[test]
    fn matching_answers_with_a_dead_connect_are_an_ip_block_not_poisoning() {
        let ips = vec!["45.83.223.193".parse::<IpAddr>().unwrap()];
        let reports = vec![report(
            "45.83.223.193",
            true,
            true,
            false,
            Some(probe(None, Phase::Connect)),
        )];
        assert_eq!(verdict(&ips, Some(&ips), &reports), Verdict::IpBlocked);
        // Without any trusted view the same evidence still says "blocked".
        assert_eq!(verdict(&ips, None, &reports), Verdict::IpBlocked);
    }

    #[test]
    fn reserved_ranges_are_flagged_and_public_addresses_are_not() {
        // The field hijack (2026-12-28) and every range a public API name
        // can never legitimately resolve to.
        for s in [
            "10.10.34.36",
            "10.64.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "192.0.2.10",
            "198.51.100.7",
            "203.0.113.9",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(is_reserved(&s.parse().unwrap()), "{s} must be reserved");
        }
        // Real public answers, including the edges just OUTSIDE the ranges.
        for s in [
            "45.83.223.193",
            "8.8.8.8",
            "1.1.1.1",
            "11.0.0.1",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.3.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:db9::1",
            "fe00::1",
        ] {
            assert!(!is_reserved(&s.parse().unwrap()), "{s} must be public");
        }
    }

    #[test]
    fn the_dns_summary_flags_a_reserved_answer_but_not_a_public_one() {
        let hijacked = Resolved {
            host: API_HOST.into(),
            addrs: vec!["10.10.34.36".parse().unwrap()],
            error: None,
            ms: 4,
        };
        let s = hijacked.summary();
        assert!(s.contains("10.10.34.36"), "{s}");
        assert!(
            s.contains("RESERVED/PRIVATE") && s.contains("hijacked"),
            "{s}"
        );
        let honest = Resolved {
            host: API_HOST.into(),
            addrs: vec!["45.83.223.193".parse().unwrap()],
            error: None,
            ms: 4,
        };
        assert!(
            !honest.summary().contains("RESERVED"),
            "{}",
            honest.summary()
        );
    }

    #[test]
    fn an_all_reserved_answer_with_a_dead_connect_is_poisoned_even_without_a_trusted_view() {
        // The 2026-12-28 field case: 10.10.34.36, blackholed, DoH unavailable.
        let system = vec!["10.10.34.36".parse::<IpAddr>().unwrap()];
        let dead = vec![report(
            "10.10.34.36",
            true,
            false,
            false,
            Some(probe(None, Phase::Connect)),
        )];
        assert_eq!(verdict(&system, None, &dead), Verdict::PoisonedDns);
        assert_eq!(verdict(&system, Some(&[]), &dead), Verdict::PoisonedDns);
        // Mixed reserved + public with a dead connect and no trusted view:
        // the guard needs ALL addresses reserved, else it stays an IP block.
        let mixed = vec![
            "10.10.34.36".parse::<IpAddr>().unwrap(),
            "45.83.223.193".parse().unwrap(),
        ];
        let both_dead = vec![
            report(
                "10.10.34.36",
                true,
                false,
                false,
                Some(probe(None, Phase::Connect)),
            ),
            report(
                "45.83.223.193",
                true,
                false,
                false,
                Some(probe(None, Phase::Connect)),
            ),
        ];
        assert_eq!(verdict(&mixed, None, &both_dead), Verdict::IpBlocked);
        // A working address still wins over the reserved flag (order: Works
        // first), and a live TCP is not the dead-connect guard's case.
        let alive = vec![report(
            "10.10.34.36",
            true,
            false,
            true,
            Some(probe(Some(206), Phase::Done)),
        )];
        assert_eq!(verdict(&system, None, &alive), Verdict::Works);
    }

    #[test]
    fn a_live_tcp_with_a_dead_handshake_names_the_deepest_phase() {
        let ips = vec!["45.83.223.193".parse::<IpAddr>().unwrap()];
        let tls = vec![report(
            "45.83.223.193",
            true,
            true,
            true,
            Some(probe(None, Phase::Tls)),
        )];
        assert_eq!(
            verdict(&ips, Some(&ips), &tls),
            Verdict::Filtered(Phase::Tls)
        );
        let headers = vec![report(
            "45.83.223.193",
            true,
            true,
            true,
            Some(probe(None, Phase::Headers)),
        )];
        assert_eq!(
            verdict(&ips, Some(&ips), &headers),
            Verdict::Filtered(Phase::Headers)
        );
        // Two addresses, one deeper than the other: report the deeper one.
        let both = vec![
            report(
                "45.83.223.193",
                true,
                true,
                true,
                Some(probe(None, Phase::Headers)),
            ),
            report(
                "45.83.223.194",
                true,
                false,
                true,
                Some(probe(None, Phase::Tls)),
            ),
        ];
        assert_eq!(
            verdict(&ips, Some(&ips), &both),
            Verdict::Filtered(Phase::Headers)
        );
    }

    #[test]
    fn a_non_2xx_status_is_a_block_page_not_a_transport_failure() {
        let ips = vec!["45.83.223.193".parse::<IpAddr>().unwrap()];
        let reports = vec![report(
            "45.83.223.193",
            true,
            true,
            true,
            Some(probe(Some(403), Phase::Done)),
        )];
        assert_eq!(
            verdict(&ips, Some(&ips), &reports),
            Verdict::HttpBlocked(403)
        );
    }

    #[test]
    fn no_answer_is_nodns_and_an_unprobed_answer_is_unknown() {
        assert_eq!(verdict(&[], None, &[]), Verdict::NoDns);
        // AAAA-only answers: TCP worked, but no forced HTTPS probe was run.
        let v6 = vec!["fc00::1".parse::<IpAddr>().unwrap()];
        let reports = vec![report("fc00::1", true, false, true, None)];
        assert_eq!(verdict(&v6, None, &reports), Verdict::Unknown);
    }

    #[test]
    fn families_are_labelled_apart() {
        let addrs: Vec<IpAddr> = vec![
            "45.83.223.193".parse().unwrap(),
            "fc00::1".parse().unwrap(),
            "45.83.223.194".parse().unwrap(),
        ];
        let (v4, v6) = split_by_family(&addrs);
        assert_eq!(v4.len(), 2);
        assert_eq!(v6.len(), 1);
        assert_eq!(Family::of(&addrs[0]), Family::V4);
        assert_eq!(Family::of(&addrs[1]), Family::V6);
        assert_eq!(Family::V4.label(), "v4");
        assert_eq!(Family::V6.label(), "v6");
    }

    #[test]
    fn the_https_probe_summary_reads_as_one_line() {
        let ok = probe(Some(206), Phase::Done);
        let s = ok.summary();
        assert!(s.contains("206") && s.contains("Range honored"), "{s}");
        let dead = HttpsProbe {
            status: None,
            ms: 10012,
            phase: Phase::Connect,
            body_bytes: 0,
            range_honored: false,
            detail: "tcp connect error: Operation timed out".into(),
        };
        let s = dead.summary();
        assert!(
            s.contains("connect") && s.contains("Operation timed out"),
            "{s}"
        );
    }
}
