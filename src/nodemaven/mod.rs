//! NodeMaven residential proxy: username construction and a SOCKS5 check.
//!
//! The username grammar is documented by NodeMaven (fixed parameter order,
//! multi-word values joined with `_`, 13-character SIDs, TTL rendered like
//! `8m20s`). The Python builder had one confirmed bug (audit A9): the regex
//! that strips pasted dashboard parameters omitted `-ttl-`, `-ipv4-`,
//! `-speed-` and `-norotate-`, so those survived into the base and were then
//! duplicated. All twelve documented markers are stripped here.
//!
//! The connectivity check replaces the hand-written SOCKS5 client (whose
//! buffered-reader discard bug is audit A10) with reqwest's maintained SOCKS5
//! connector. Credentials never appear in error text.

pub mod countries;

use std::time::Duration;

use unicode_normalization::UnicodeNormalization;

use crate::{Error, Result};
use countries::COUNTRIES;

/// A resolved NodeMaven location. `raw` keeps the user's original input for
/// state persistence (field-compatible with the Python state.json).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Location {
    pub country: String,
    pub region: Option<String>,
    pub city: Option<String>,
    pub raw: String,
}

/// NodeMaven location value: lowercase, accents stripped, spaces/hyphens to
/// `_`, everything else dropped (matches the Python `slug`).
pub fn slug(text: &str) -> String {
    let decomposed: String = text
        .nfkd()
        .filter(|c| !unicode_normalization::char::is_combining_mark(*c))
        .collect();
    let lowered = decomposed.trim().to_lowercase();
    let mut out = String::new();
    let mut in_sep = false;
    for c in lowered.chars() {
        if c.is_whitespace() || c == '-' {
            if !in_sep {
                out.push('_');
                in_sep = true;
            }
        } else {
            in_sep = false;
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                out.push(c);
            }
        }
    }
    out.trim_matches('_').to_string()
}

/// Country name, alias or ISO code -> two-letter code. Aliases win over raw
/// ISO codes ("uk" is not ISO; it maps to "gb").
pub fn resolve_country(text: &str) -> Result<String> {
    let t = text.trim().to_lowercase();
    if let Some(&(_, code)) = COUNTRIES.iter().find(|(k, _)| *k == t) {
        return Ok(code.to_string());
    }
    let t2 = slug(&t).replace('_', " ");
    if let Some(&(_, code)) = COUNTRIES.iter().find(|(k, _)| *k == t2) {
        return Ok(code.to_string());
    }
    if t.len() == 2
        && t.chars().all(|c| c.is_ascii_lowercase())
        && COUNTRIES.iter().any(|(_, v)| *v == t)
    {
        return Ok(t);
    }
    Err(Error::user(format!(
        "unknown country '{text}' - use a name like Norway or a 2-letter code like no"
    )))
}

/// `"Norway" | "Norway/Oslo" | "US/California/Los Angeles" | "no"`.
pub fn parse_location(text: &str) -> Result<Location> {
    let parts: Vec<&str> = text
        .split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(Error::user("empty location"));
    }
    let country = resolve_country(parts[0])?;
    let (mut region, mut city) = (None, None);
    if parts.len() == 2 {
        city = Some(slug(parts[1]));
    } else if parts.len() >= 3 {
        region = Some(slug(parts[1]));
        city = Some(slug(parts[2]));
    }
    Ok(Location {
        country,
        region,
        city,
        raw: text.to_string(),
    })
}

/// A fresh 13-character session id (hex, like the Python `secrets.token_hex`).
pub fn new_sid() -> String {
    let mut b = [0u8; 7];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    hex[..13].to_string()
}

/// TTL seconds clamped to NodeMaven's 60..86400 range, rendered `1h2m3s`.
pub fn fmt_ttl(seconds: i64) -> String {
    let s = seconds.clamp(60, 86400);
    let (h, rem) = (s / 3600, s % 3600);
    let (m, sec) = (rem / 60, rem % 60);
    let mut out = String::new();
    if h > 0 {
        out.push_str(&format!("{h}h"));
    }
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if sec > 0 || out.is_empty() {
        out.push_str(&format!("{sec}s"));
    }
    out
}

/// Every parameter marker documented by NodeMaven. The Python strip-regex
/// omitted the last four (audit A9).
const PARAM_MARKERS: &[&str] = &[
    "-country-",
    "-region-",
    "-city-",
    "-zip-",
    "-isp-",
    "-sid-",
    "-filter-",
    "-type-",
    "-ttl-",
    "-ipv4-",
    "-speed-",
    "-norotate-",
];

/// The base username: everything before the first pasted parameter marker.
pub fn strip_base(base: &str) -> &str {
    let base = base.trim();
    let cut = PARAM_MARKERS
        .iter()
        .filter_map(|m| base.find(m))
        .min()
        .unwrap_or(base.len());
    &base[..cut]
}

/// A `--nm-user` value as NodeMaven's gateway will see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The part before the first `-param-value` marker.
    pub value: String,
    /// Set when the input had to be rewritten (the caller prints it).
    pub note: Option<String>,
}

/// Fold user input into NodeMaven's proxy-username form.
///
/// The gateway knows no e-mail addresses: the login is the *Proxy Username*
/// from dashboard.nodemaven.com -> Proxy Setup, which is the account address
/// with `@` and `.` replaced by `_` (`first.last@gmail.com` ->
/// `first_last_gmail_com`). A pasted address is folded here; a value without
/// an `@` is returned unchanged, so an already-correct dashboard username is
/// never rewritten. Deliberate divergence from the Python builder, which sent
/// the address verbatim and had the gateway answer 0x01.
pub fn normalize_login(raw: &str) -> Login {
    let base = strip_base(raw).trim().trim_matches('"').trim();
    if !base.contains('@') {
        return Login {
            value: base.to_string(),
            note: None,
        };
    }
    let mut folded: String = base
        .chars()
        .map(|c| if c == '@' || c == '.' { '_' } else { c })
        .collect();
    while folded.contains("__") {
        folded = folded.replace("__", "_");
    }
    let folded = folded.trim_matches('_').to_string();
    let domain = base.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
    let note = if domain.contains('.') {
        format!(
            "'{base}' read as an e-mail: using proxy username '{folded}' \
             (NodeMaven replaces '@' and '.' with '_'; copy the Proxy Username \
             from dashboard.nodemaven.com -> Proxy Setup to skip this)"
        )
    } else {
        // Field case: 'name@2gmailcom' - the '@' ended up before the first
        // letter of the domain. Still fold it, but say so loudly.
        format!(
            "WARNING '{base}' does not look like an e-mail (no '.' after the '@'): \
             folding it to '{folded}' anyway. If your address is name@domain.com, \
             the '@' goes before the name, not inside it."
        )
    };
    Login {
        note: Some(note),
        value: folded,
    }
}

/// Reject a login the gateway would answer `0x01` / `407` to, before a socket
/// exists. `-` is refused because it is the gateway's parameter separator: a
/// login containing one would be cut in half by the server.
pub fn validate_login(login: &str) -> Result<()> {
    let problem = if login.is_empty() {
        Some("it is empty".to_string())
    } else if login.len() > 200 {
        Some(format!(
            "it is {} bytes, over the 200-byte limit",
            login.len()
        ))
    } else if let Some(c) = login
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '.'))
    {
        Some(format!(
            "it contains {c:?}, which the gateway does not take (letters, digits, \
             '_' and '.' only - '-' is its parameter separator)"
        ))
    } else if login.starts_with('_') || login.starts_with('.') {
        Some("it starts with a separator".to_string())
    } else if login.ends_with('_') || login.ends_with('.') {
        Some("it ends with a separator".to_string())
    } else {
        None
    };
    match problem {
        None => Ok(()),
        Some(why) => Err(Error::user(format!(
            "NodeMaven login '{login}' cannot work: {why}. Use the Proxy Username \
             (not the account e-mail) from dashboard.nodemaven.com -> Proxy Setup; \
             it looks like 'name_domain_com'."
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsernameOptions {
    pub sid: Option<String>,
    pub isp: Option<String>,
    pub zip: Option<String>,
    /// "medium" (default), "high", or "none"/"" to omit.
    pub filter: String,
    pub speed_fast: bool,
    pub mobile: bool,
    pub ipv4_only: bool,
    pub ttl: Option<i64>,
    pub norotate: bool,
    /// Rotating session: no sid, ttl or norotate are emitted.
    pub rotating: bool,
}

impl Default for UsernameOptions {
    fn default() -> Self {
        Self {
            sid: None,
            isp: None,
            zip: None,
            filter: "medium".to_string(),
            speed_fast: false,
            mobile: false,
            ipv4_only: false,
            ttl: None,
            norotate: false,
            rotating: false,
        }
    }
}

/// Build the full SOCKS5 username. Order is fixed by NodeMaven's grammar:
/// base, country, (zip | region, city), isp, type, ipv4, sid, ttl, filter,
/// speed, norotate.
pub fn build_username(base: &str, loc: &Location, opts: &UsernameOptions) -> Result<String> {
    let login = normalize_login(base);
    let base = login.value.as_str();
    validate_login(base)?;
    if loc.country.len() != 2 || !loc.country.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(Error::user(format!(
            "country '{}' must be a two-letter code (use parse_location/resolve_country)",
            loc.country
        )));
    }
    let mut parts: Vec<String> = vec![base.to_string(), "country".into(), loc.country.clone()];
    if let Some(z) = &opts.zip {
        parts.push("zip".into());
        parts.push(z.clone());
    } else {
        if let Some(r) = &loc.region {
            parts.push("region".into());
            parts.push(r.clone());
        }
        if let Some(c) = &loc.city {
            parts.push("city".into());
            parts.push(c.clone());
        }
    }
    if let Some(isp) = &opts.isp {
        parts.push("isp".into());
        parts.push(slug(isp));
    }
    if opts.mobile {
        parts.extend(["type".to_string(), "mobile".to_string()]);
    }
    if opts.ipv4_only {
        parts.extend(["ipv4".to_string(), "true".to_string()]);
    }
    if !opts.rotating {
        let sid = opts.sid.clone().unwrap_or_else(new_sid);
        if sid.len() != 13 || !sid.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::user(format!(
                "SID '{sid}' must be exactly 13 alphanumeric characters"
            )));
        }
        parts.push("sid".into());
        parts.push(sid);
        if let Some(ttl) = opts.ttl {
            if ttl > 0 {
                parts.push("ttl".into());
                parts.push(fmt_ttl(ttl));
            }
        }
    }
    if !opts.filter.is_empty() && opts.filter != "none" {
        parts.push("filter".into());
        parts.push(opts.filter.clone());
    }
    if opts.speed_fast {
        parts.extend(["speed".to_string(), "fast".to_string()]);
    }
    if opts.norotate && !opts.rotating {
        parts.extend(["norotate".to_string(), "true".to_string()]);
    }
    Ok(parts.join("-"))
}

/// Which proxy protocol the gateway port speaks. NodeMaven's gate serves
/// SOCKS5 on 1080 and HTTP CONNECT on 8080 with the SAME username/password
/// and the SAME sticky exit (user-confirmed 2026-12-30). Multilogin needs
/// the HTTP method; Surge's `http`/`https` proxy types carry no UDP, so
/// HTTP mode keeps a SOCKS5 sibling for WebRTC (slice 58).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Socks5,
    Http,
}

impl Transport {
    /// NodeMaven's well-known ports: 8080 = HTTP, anything else = SOCKS5
    /// (1080 is the SOCKS5 default). An explicit override wins at the CLI.
    pub fn from_port(port: u16) -> Self {
        if port == 8080 {
            Transport::Http
        } else {
            Transport::Socks5
        }
    }

    /// reqwest proxy scheme for the credential check. socks5h resolves the
    /// target hostname BY the proxy (DNS off the local resolver); http uses
    /// HTTP CONNECT, which also resolves remotely.
    pub fn scheme(self) -> &'static str {
        match self {
            Transport::Socks5 => "socks5h",
            Transport::Http => "http",
        }
    }

    /// Surge [Proxy] policy type.
    pub fn surge_type(self) -> &'static str {
        match self {
            Transport::Socks5 => "socks5",
            Transport::Http => "http",
        }
    }
}

/// A full proxy string `host:port:user:pass` taken apart (user demand
/// 2026-12-30: paste the whole proxy, the tool uses it). The username's
/// NodeMaven tokens are parsed back into a location + options so `rotate`
/// can keep the template and only swap the sid.
#[derive(Debug, Clone)]
pub struct ParsedProxy {
    pub host: String,
    pub port: u16,
    pub password: String,
    pub base: String,
    pub location: Location,
    pub options: UsernameOptions,
    pub transport: Transport,
}

/// Parse `host:port:user:pass`. The password may itself contain ':' (only
/// the first three separators are structural). The username must carry a
/// `-country-` token; its other tokens rebuild the sticky-session template.
pub fn parse_proxy_string(input: &str) -> Result<ParsedProxy> {
    let s = input.trim().trim_matches(|c| c == '[' || c == ']');
    let mut parts = s.splitn(4, ':');
    let host = parts.next().unwrap_or("").trim().to_string();
    let port_s = parts.next().unwrap_or("").trim();
    let user = parts.next().unwrap_or("").trim();
    let password = parts.next().unwrap_or("").to_string();
    if host.is_empty() || port_s.is_empty() || user.is_empty() || password.is_empty() {
        return Err(Error::user(
            "a full proxy needs four parts: host:port:user:pass \
             (e.g. gate.nodemaven.com:8080:USER-country-gb-sid-…:PASS)",
        ));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| Error::user(format!("proxy port '{port_s}' is not a number 1-65535")))?;
    if port == 0 {
        return Err(Error::user("proxy port must be non-zero"));
    }
    let base = strip_base(user).to_string();
    let login = normalize_login(&base);
    validate_login(&login.value)?;
    let (location, options) = parse_username_tokens(user)?;
    Ok(ParsedProxy {
        host,
        port,
        password,
        base: login.value,
        location,
        options,
        transport: Transport::from_port(port),
    })
}

/// Parse the `-key-value` tokens of a NodeMaven username into a location and
/// the session options. The base (before the first marker) is ignored here.
/// Unknown tokens are refused so a typo surfaces instead of silently
/// dropping targeting. Values are single dash-free segments (the gateway's
/// grammar); multi-word values use '_' (slug).
pub fn parse_username_tokens(user: &str) -> Result<(Location, UsernameOptions)> {
    let tail = &user[strip_base(user).len()..];
    let toks: Vec<&str> = tail.split('-').filter(|t| !t.is_empty()).collect();
    let mut loc = Location {
        country: String::new(),
        region: None,
        city: None,
        raw: String::new(),
    };
    let mut opts = UsernameOptions::default();
    let mut i = 0;
    while i < toks.len() {
        let key = toks[i];
        let val = toks.get(i + 1).copied().unwrap_or("");
        match key {
            "country" => {
                loc.country = val.to_ascii_lowercase();
                i += 2;
            }
            "region" => {
                loc.region = Some(val.to_string());
                i += 2;
            }
            "city" => {
                loc.city = Some(val.to_string());
                i += 2;
            }
            "zip" => {
                opts.zip = Some(val.to_string());
                i += 2;
            }
            "isp" => {
                opts.isp = Some(val.to_string());
                i += 2;
            }
            "sid" => {
                opts.sid = Some(val.to_string());
                i += 2;
            }
            "ttl" => {
                opts.ttl = Some(parse_ttl(val)?);
                i += 2;
            }
            "filter" => {
                opts.filter = val.to_string();
                i += 2;
            }
            "type" if val == "mobile" => {
                opts.mobile = true;
                i += 2;
            }
            "ipv4" if val == "true" => {
                opts.ipv4_only = true;
                i += 2;
            }
            "speed" if val == "fast" => {
                opts.speed_fast = true;
                i += 2;
            }
            "norotate" if val == "true" => {
                opts.norotate = true;
                i += 2;
            }
            other => {
                return Err(Error::user(format!(
                    "unknown NodeMaven username token '{other}' (value '{val}'); \
                     expected country/region/city/zip/isp/sid/ttl/filter/type/ipv4/speed/norotate"
                )));
            }
        }
    }
    if loc.country.len() != 2 || !loc.country.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(Error::user(
            "the proxy username needs a two-letter -country- code (e.g. -country-gb)",
        ));
    }
    loc.raw = loc.country.to_ascii_uppercase();
    // A username with no sid is a rotating session (new IP every request).
    opts.rotating = opts.sid.is_none();
    Ok((loc, opts))
}

/// Reverse of [`fmt_ttl`]: `1h2m3s` / `8m20s` / `600s` → seconds.
fn parse_ttl(s: &str) -> Result<i64> {
    let mut total: i64 = 0;
    let mut num = String::new();
    for c in s.chars() {
        match c {
            '0'..='9' => num.push(c),
            'h' | 'm' | 's' => {
                let n: i64 = num
                    .parse()
                    .map_err(|_| Error::user(format!("invalid ttl '{s}'")))?;
                total += n * match c {
                    'h' => 3600,
                    'm' => 60,
                    _ => 1,
                };
                num.clear();
            }
            _ => return Err(Error::user(format!("invalid ttl '{s}'"))),
        }
    }
    if !num.is_empty() || total == 0 {
        return Err(Error::user(format!("invalid ttl '{s}'")));
    }
    Ok(total)
}

/// What a SOCKS5 check actually proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    /// Credentials accepted and the target answered.
    Ok,
    /// The gateway answered `0x01` / `407`: wrong login, wrong password, or a
    /// parameter value it refuses (it reports all three the same way).
    Auth,
    /// Nothing answered: timeout, refused, DNS, TLS.
    Network,
    /// It answered, but not with the JSON we expected.
    Other,
}

/// Outcome of the SOCKS5 connectivity check.
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub ok: bool,
    pub kind: CheckKind,
    pub ip: Option<String>,
    pub detail: Option<String>,
}

impl CheckResult {
    /// One next step for the user, or `None` when the check passed.
    pub fn hint(&self) -> Option<&'static str> {
        match self.kind {
            CheckKind::Ok => None,
            CheckKind::Auth => Some(
                "the gateway refused the login/password pair: copy the Proxy Username and \
                 Proxy Password from dashboard.nodemaven.com -> Proxy Setup (the account \
                 e-mail/password is a different pair). A parameter value it dislikes is \
                 reported the same way - ttl must be lower case, country must exist in the \
                 pool, sid must be 13 alphanumerics with no '-'.",
            ),
            CheckKind::Network => Some(
                "no answer from the gateway at all: check this machine's network/firewall, \
                 or pass --no-proxy-check to skip",
            ),
            CheckKind::Other => {
                Some("the proxy answered but not with ipinfo JSON; check --nm-host/--nm-port")
            }
        }
    }
}

/// SOCKS5 through NodeMaven, directly (not via Mullvad), fetching
/// `https://ipinfo.io/json` to prove auth + egress.
pub fn check(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
) -> CheckResult {
    check_with_target(
        username,
        password,
        host,
        port,
        timeout,
        "https://ipinfo.io/json",
    )
}

/// Same check against an arbitrary URL (the integration tests point this at a
/// fake SOCKS5 server with a plain-HTTP target). SOCKS5 transport.
pub fn check_with_target(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    url: &str,
) -> CheckResult {
    check_with_target_transport(
        username,
        password,
        host,
        port,
        timeout,
        url,
        Transport::Socks5,
    )
}

/// Transport-aware check: SOCKS5 (socks5h) or HTTP CONNECT (http). Both
/// resolve the target hostname BY the proxy, keeping DNS off the local
/// resolver; credentials go through basic_auth, never into the URL.
pub fn check_with_target_transport(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    url: &str,
    transport: Transport,
) -> CheckResult {
    let mut out = CheckResult {
        ok: false,
        kind: CheckKind::Other,
        ip: None,
        detail: None,
    };
    let client = match crate::net::client_with_auth(
        &format!("{}://{host}:{port}", transport.scheme()),
        username,
        password,
        timeout,
    ) {
        Ok(c) => c,
        Err(e) => {
            out.kind = CheckKind::Network;
            out.detail = Some(scrub(&e.to_string(), password));
            return out;
        }
    };
    let resp = match client.get(url).send() {
        Ok(r) => r,
        Err(e) => {
            let (msg, kind) = classify(&e, password);
            out.kind = kind;
            out.detail = Some(msg);
            return out;
        }
    };
    let body: serde_json::Value = match resp.json() {
        Ok(v) => v,
        Err(e) => {
            out.detail = Some(scrub(&format!("bad JSON from target: {e}"), password));
            return out;
        }
    };
    let get = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    out.ok = true;
    out.kind = CheckKind::Ok;
    out.ip = body.get("ip").and_then(|v| v.as_str()).map(String::from);
    out.detail = Some(format!(
        "{} {} {} - {}",
        get("country"),
        get("region"),
        get("city"),
        get("org")
    ));
    out
}

/// What the wording of an error chain proves. Split out from `classify` so it
/// can be tested without a live SOCKS5 server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bent {
    Auth,
    Refused,
    Network,
    Unknown,
}

/// The order here *is* the fix. hyper-util renders a refused SOCKS5 login
/// (reply `0x01`) as "credentials not accepted", which contains neither
/// "auth" nor "407"; the old "connect" catch-all therefore claimed it and a
/// password the gateway had just rejected was reported as a *network* warning.
/// `setup` then warned, carried on, and died later on the Mullvad API with a
/// message that blamed the network (field report, 2026-12-23).
fn bent(msg: &str) -> Bent {
    let l = msg.to_lowercase();
    const AUTH: [&str; 5] = ["auth", "credential", "not accepted", "0x01", "user/pass"];
    if AUTH.iter().any(|m| l.contains(m)) {
        return Bent::Auth;
    }
    const REFUSED: [&str; 4] = ["refused", "unreachable", "not allowed", "ttl expired"];
    if REFUSED.iter().any(|m| l.contains(m)) {
        return Bent::Refused;
    }
    const NETWORK: [&str; 6] = [
        "timed out",
        "timeout",
        "deadline",
        "dns",
        "lookup",
        "connect",
    ];
    if NETWORK.iter().any(|m| l.contains(m)) {
        return Bent::Network;
    }
    Bent::Unknown
}

/// Classify one error-chain string into a message plus a [`CheckKind`].
fn classify_msg(msg: &str) -> (String, CheckKind) {
    match bent(msg) {
        Bent::Auth => (
            format!("SOCKS5 authentication rejected (0x01 / 407) - {msg}"),
            CheckKind::Auth,
        ),
        Bent::Refused => (
            format!("SOCKS5 CONNECT refused - location may have no inventory ({msg})"),
            CheckKind::Other,
        ),
        Bent::Network => (
            format!("no answer from the gateway ({msg})"),
            CheckKind::Network,
        ),
        Bent::Unknown => (msg.to_string(), CheckKind::Other),
    }
}

fn classify(e: &reqwest::Error, password: &str) -> (String, CheckKind) {
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    let (friendly, kind) = classify_msg(&msg);
    (scrub(&friendly, password), kind)
}

/// Never let the password reach logs or error text.
fn scrub(s: &str, password: &str) -> String {
    if password.is_empty() {
        s.to_string()
    } else {
        s.replace(password, "***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "abc1234567890";

    fn opts() -> UsernameOptions {
        UsernameOptions {
            sid: Some(SID.to_string()),
            ..Default::default()
        }
    }

    /// Known-answer vectors generated by running the Python builder with the
    /// same inputs (random SIDs replaced by the fixed one above), with one
    /// deliberate change: the e-mail is folded to the dashboard's
    /// `user_example_com` form (see `normalize_login`).
    #[test]
    fn a_refused_login_is_an_auth_failure_not_a_network_one() {
        // Exactly what reqwest/hyper-util printed in the field transcript.
        let field = "error sending request for url (https://ipinfo.io/json): \
                     client error (Connect): error connecting to socks proxy: \
                     SOCKS error: credentials not accepted";
        assert_eq!(classify_msg(field).1, CheckKind::Auth);
        assert_eq!(
            classify_msg("SOCKS error: server does not support user/pass authentication").1,
            CheckKind::Auth
        );
        // Same shape, no answer: still a network problem.
        let net = "error sending request for url (https://ipinfo.io/json): \
                   client error (Connect): error connecting to socks proxy: \
                   SOCKS error: failed to create underlying connection";
        assert_eq!(classify_msg(net).1, CheckKind::Network);
        assert_eq!(
            classify_msg("SOCKS5 CONNECT refused - location has no inventory").1,
            CheckKind::Other
        );
    }

    #[test]
    fn usernames_match_the_python_builder_with_the_login_folded() {
        let cases: Vec<(&str, UsernameOptions, &str)> = vec![
            ("no", opts(), "user_example_com-country-no-sid-abc1234567890-filter-medium"),
            ("no", {
                let mut o = opts();
                o.zip = None;
                o
            }, "user_example_com-country-no-sid-abc1234567890-filter-medium"),
            ("Norway/Oslo", opts(),
             "user_example_com-country-no-city-oslo-sid-abc1234567890-filter-medium"),
            ("US/California/Los Angeles", opts(),
             "user_example_com-country-us-region-california-city-los_angeles-sid-abc1234567890-filter-medium"),
            ("us", {
                let mut o = opts();
                o.zip = Some("90039".into());
                o
            }, "user_example_com-country-us-zip-90039-sid-abc1234567890-filter-medium"),
            ("gb", {
                let mut o = opts();
                o.isp = Some("BT".into());
                o
            }, "user_example_com-country-gb-isp-bt-sid-abc1234567890-filter-medium"),
            ("no", {
                let mut o = opts();
                o.mobile = true;
                o.ipv4_only = true;
                o.ttl = Some(500);
                o.norotate = true;
                o.speed_fast = true;
                o
            }, "user_example_com-country-no-type-mobile-ipv4-true-sid-abc1234567890-ttl-8m20s-filter-medium-speed-fast-norotate-true"),
            ("no", {
                let mut o = opts();
                o.rotating = true;
                o.ttl = Some(500);
                o.norotate = true;
                o
            }, "user_example_com-country-no-filter-medium"),
            ("no", {
                let mut o = opts();
                o.filter = "none".into();
                o
            }, "user_example_com-country-no-sid-abc1234567890"),
        ];
        for (loc_text, o, want) in cases {
            let loc = parse_location(loc_text).unwrap();
            assert_eq!(
                build_username("user_example_com", &loc, &o).unwrap(),
                want,
                "{loc_text}"
            );
        }
    }

    /// Regression for audit A9: pasted -ttl-/-ipv4-/-speed-/-norotate- must be
    /// stripped from the base, not carried through and duplicated.
    #[test]
    fn pasted_parameters_are_stripped_including_the_four_the_python_missed() {
        let loc = parse_location("no").unwrap();
        let mut o = opts();
        o.ttl = Some(500);
        let want = "user_example_com-country-no-sid-abc1234567890-ttl-8m20s-filter-medium";
        for pasted in [
            "user_example_com-ttl-8m20s-ipv4-true-speed-fast-norotate-true",
            "user_example_com-ipv4-true",
            "user_example_com-speed-fast",
            "user_example_com-norotate-true",
            "user_example_com-country-gb-isp-bt-sid-abc1234567890-filter-medium",
        ] {
            assert_eq!(build_username(pasted, &loc, &o).unwrap(), want, "{pasted}");
        }
    }

    #[test]
    fn emails_are_folded_into_the_dashboard_username() {
        for (raw, want) in [
            ("parsafakhar2@gmail.com", "parsafakhar2_gmail_com"),
            (
                "first.last@sub.example.co.uk",
                "first_last_sub_example_co_uk",
            ),
            ("  a@b.com  ", "a_b_com"),
            ("\"a@b.com\"", "a_b_com"),
            ("parsafakhar2_gmail_com", "parsafakhar2_gmail_com"),
        ] {
            assert_eq!(normalize_login(raw).value, want, "{raw}");
        }
        // Idempotent: feeding the folded value back changes nothing.
        let once = normalize_login("a@b.com").value;
        let twice = normalize_login(&once).value;
        assert_eq!(once, twice);
        assert!(normalize_login("a@b.com").note.is_some());
        assert!(normalize_login("a_b_com").note.is_none());
    }

    #[test]
    fn a_swapped_at_sign_is_called_out() {
        let bad = normalize_login("parsafakhar@2gmailcom");
        assert_eq!(bad.value, "parsafakhar_2gmailcom");
        let note = bad.note.unwrap_or_default();
        assert!(note.contains("WARNING"), "{note}");
        assert!(note.contains("before the name"), "{note}");
        // A real address keeps the quiet note.
        let good = normalize_login("parsafakhar2@gmail.com")
            .note
            .unwrap_or_default();
        assert!(!good.contains("WARNING"), "{good}");
    }

    #[test]
    fn unusable_logins_are_rejected_before_any_socket() {
        for bad in [
            "",
            "   ",
            "a b",
            "a@b.com-x",
            "a:b",
            "-lead",
            "tail-",
            "a/b",
        ] {
            assert!(
                validate_login(&normalize_login(bad).value).is_err(),
                "{bad:?} should be refused"
            );
        }
        for ok in ["a_b_com", "user2", "first.last", "a1_b"] {
            assert!(validate_login(ok).is_ok(), "{ok:?}");
        }
        // The whole builder refuses too, with an actionable message.
        let loc = parse_location("no").unwrap();
        let err = build_username("a b", &loc, &opts())
            .unwrap_err()
            .to_string();
        assert!(err.contains("Proxy Setup"), "{err}");
    }

    #[test]
    fn a_pasted_email_reaches_the_username_folded() {
        let loc = parse_location("UK").unwrap();
        let mut o = opts();
        o.isp = Some("bt".into());
        assert_eq!(
            build_username("parsafakhar2@gmail.com", &loc, &o).unwrap(),
            "parsafakhar2_gmail_com-country-gb-isp-bt-sid-abc1234567890-filter-medium"
        );
    }

    #[test]
    fn ttl_formatting_matches_the_python() {
        assert_eq!(fmt_ttl(500), "8m20s");
        assert_eq!(fmt_ttl(5), "1m");
        assert_eq!(fmt_ttl(999999), "24h");
        assert_eq!(fmt_ttl(3661), "1h1m1s");
        assert_eq!(fmt_ttl(60), "1m");
        assert_eq!(fmt_ttl(3600), "1h");
        assert_eq!(fmt_ttl(-3), "1m");
    }

    #[test]
    fn slug_strips_accents_and_joins_words() {
        assert_eq!(slug("São Paulo"), "sao_paulo");
        assert_eq!(slug("Los Angeles"), "los_angeles");
        assert_eq!(slug("St. Louis"), "st_louis");
        assert_eq!(slug("  Baden-Baden  "), "baden_baden");
    }

    #[test]
    fn country_aliases_and_codes_resolve() {
        assert_eq!(resolve_country("Norway").unwrap(), "no");
        assert_eq!(resolve_country("uk").unwrap(), "gb");
        assert_eq!(resolve_country("USA").unwrap(), "us");
        assert_eq!(resolve_country("no").unwrap(), "no");
        assert_eq!(resolve_country(" NO ").unwrap(), "no");
        assert_eq!(resolve_country("United Kingdom").unwrap(), "gb");
        assert!(resolve_country("atlantis").is_err());
        assert!(resolve_country("xx").is_err());
    }

    #[test]
    fn location_parsing_shapes() {
        let l = parse_location("Norway").unwrap();
        assert_eq!(
            (l.country.as_str(), l.region.as_deref(), l.city.as_deref()),
            ("no", None, None)
        );
        let l = parse_location("Norway/Oslo").unwrap();
        assert_eq!(
            (l.country.as_str(), l.region.as_deref(), l.city.as_deref()),
            ("no", None, Some("oslo"))
        );
        let l = parse_location("US/California/Los Angeles").unwrap();
        assert_eq!(l.region.as_deref(), Some("california"));
        assert_eq!(l.city.as_deref(), Some("los_angeles"));
        assert_eq!(l.raw, "US/California/Los Angeles");
        assert!(parse_location("  ").is_err());
    }

    #[test]
    fn sids_are_13_hex_chars_and_validated() {
        let s = new_sid();
        assert_eq!(s.len(), 13);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
        let loc = parse_location("no").unwrap();
        let mut o = opts();
        o.sid = Some("too-short".into());
        assert!(build_username("base", &loc, &o).is_err());
        o.sid = Some("abcdefghijklm!".into());
        assert!(build_username("base", &loc, &o).is_err());
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let loc = parse_location("no").unwrap();
        assert!(build_username("   ", &loc, &opts()).is_err());
        assert!(build_username("-country-no", &loc, &opts()).is_err());
        let bad = Location {
            country: "norway".into(),
            region: None,
            city: None,
            raw: String::new(),
        };
        assert!(build_username("base", &bad, &opts()).is_err());
    }

    #[test]
    fn passwords_are_scrubbed_from_error_text() {
        assert_eq!(scrub("bad secret123 here", "secret123"), "bad *** here");
        assert_eq!(scrub("nothing", ""), "nothing");
    }

    #[test]
    fn parses_the_users_full_http_proxy_pattern() {
        // The exact shape from LAST_RUN 2026-12-30 (HTTP 8080, zip, sticky
        // norotate session). Password may contain ':' — only 3 splits.
        let p = parse_proxy_string(
            "gate.nodemaven.com:8080:ZuanZuan_gmail_com-country-gb-zip-DH4-\
             sid-07bb3137f91a4-speed-fast-norotate-true:pass:word",
        )
        .unwrap();
        assert_eq!(p.host, "gate.nodemaven.com");
        assert_eq!(p.port, 8080);
        assert_eq!(p.password, "pass:word");
        assert_eq!(p.base, "ZuanZuan_gmail_com");
        assert_eq!(p.transport, Transport::Http);
        assert_eq!(p.location.country, "gb");
        assert_eq!(p.options.zip.as_deref(), Some("DH4"));
        assert_eq!(p.options.sid.as_deref(), Some("07bb3137f91a4"));
        assert!(p.options.speed_fast);
        assert!(p.options.norotate);
        assert!(!p.options.rotating);
        // Rebuilding from the parsed template reproduces a canonical username
        // with the same sid (rotate swaps only the sid).
        let rebuilt = build_username(&p.base, &p.location, &p.options).unwrap();
        assert!(rebuilt.contains("-country-gb-"));
        assert!(rebuilt.contains("-zip-DH4-"));
        assert!(rebuilt.contains("-sid-07bb3137f91a4-"));
        assert!(rebuilt.contains("-speed-fast-"));
        assert!(rebuilt.ends_with("-norotate-true"));
    }

    #[test]
    fn parses_socks5_port_and_region_city() {
        let p = parse_proxy_string(
            "gate.nodemaven.com:1080:user-country-us-region-california-city-los_angeles-\
             isp-bt-filter-high-ttl-1h2m3s-sid-abcdefghijklm:pw",
        )
        .unwrap();
        assert_eq!(p.transport, Transport::Socks5);
        assert_eq!(p.location.country, "us");
        assert_eq!(p.location.region.as_deref(), Some("california"));
        assert_eq!(p.location.city.as_deref(), Some("los_angeles"));
        assert_eq!(p.options.isp.as_deref(), Some("bt"));
        assert_eq!(p.options.filter, "high");
        assert_eq!(p.options.ttl, Some(3723));
    }

    #[test]
    fn a_username_without_sid_is_rotating() {
        let (loc, opts) = parse_username_tokens("user-country-gb-filter-medium").unwrap();
        assert_eq!(loc.country, "gb");
        assert!(opts.rotating);
        assert!(opts.sid.is_none());
    }

    #[test]
    fn bracketed_input_and_bad_parts_are_handled() {
        let p = parse_proxy_string("[gate.nodemaven.com:1080:user-country-gb:pw]").unwrap();
        assert_eq!(p.host, "gate.nodemaven.com");
        assert!(parse_proxy_string("gate.nodemaven.com:1080:user-country-gb").is_err());
        assert!(parse_proxy_string("gate:0:user-country-gb:pw").is_err());
        assert!(parse_proxy_string("gate:notaport:user-country-gb:pw").is_err());
        // missing country
        assert!(parse_proxy_string("gate:1080:user-zip-DH4:pw").is_err());
        // unknown token
        assert!(parse_proxy_string("gate:1080:user-country-gb-bogus-x:pw").is_err());
    }

    #[test]
    fn ttl_round_trips() {
        assert_eq!(parse_ttl("1h2m3s").unwrap(), 3723);
        assert_eq!(parse_ttl("8m20s").unwrap(), 500);
        assert_eq!(parse_ttl("600s").unwrap(), 600);
        assert_eq!(fmt_ttl(parse_ttl("1h2m3s").unwrap()), "1h2m3s");
        assert!(parse_ttl("0s").is_err());
        assert!(parse_ttl("abc").is_err());
        assert!(parse_ttl("12").is_err());
    }

    #[test]
    fn transport_from_port_and_schemes() {
        assert_eq!(Transport::from_port(8080), Transport::Http);
        assert_eq!(Transport::from_port(1080), Transport::Socks5);
        assert_eq!(Transport::from_port(9999), Transport::Socks5);
        assert_eq!(Transport::Http.scheme(), "http");
        assert_eq!(Transport::Socks5.scheme(), "socks5h");
        assert_eq!(Transport::Http.surge_type(), "http");
        assert_eq!(Transport::default(), Transport::Socks5);
    }
}
