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

#[derive(Debug, Clone)]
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
    let base = strip_base(base);
    if base.is_empty() {
        return Err(Error::user("NodeMaven base username is empty"));
    }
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

/// Outcome of the SOCKS5 connectivity check.
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub ok: bool,
    pub ip: Option<String>,
    pub detail: Option<String>,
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
/// fake SOCKS5 server with a plain-HTTP target).
pub fn check_with_target(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    url: &str,
) -> CheckResult {
    let mut out = CheckResult {
        ok: false,
        ip: None,
        detail: None,
    };
    // socks5h via the shared factory: the hostname is resolved BY the proxy,
    // matching the Python client (ATYP=domain) and keeping DNS off the local
    // resolver. Credentials go through basic_auth, never into the URL.
    let client = match crate::net::client_with_auth(
        &format!("socks5h://{host}:{port}"),
        username,
        password,
        timeout,
    ) {
        Ok(c) => c,
        Err(e) => {
            out.detail = Some(scrub(&e.to_string(), password));
            return out;
        }
    };
    let resp = match client.get(url).send() {
        Ok(r) => r,
        Err(e) => {
            out.detail = Some(classify(&e, password));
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

fn classify(e: &reqwest::Error, password: &str) -> String {
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    let lower = msg.to_lowercase();
    let friendly = if lower.contains("auth") {
        "authentication rejected - check username/password".to_string()
    } else if lower.contains("refused")
        || lower.contains("unreachable")
        || lower.contains("not allowed")
        || lower.contains("ttl expired")
    {
        format!("SOCKS5 CONNECT refused - location may have no inventory ({msg})")
    } else {
        msg
    };
    scrub(&friendly, password)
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
    /// same inputs (random SIDs replaced by the fixed one above).
    #[test]
    fn usernames_match_the_python_builder() {
        let cases: Vec<(&str, UsernameOptions, &str)> = vec![
            ("no", opts(), "user@example.com-country-no-sid-abc1234567890-filter-medium"),
            ("no", {
                let mut o = opts();
                o.zip = None;
                o
            }, "user@example.com-country-no-sid-abc1234567890-filter-medium"),
            ("Norway/Oslo", opts(),
             "user@example.com-country-no-city-oslo-sid-abc1234567890-filter-medium"),
            ("US/California/Los Angeles", opts(),
             "user@example.com-country-us-region-california-city-los_angeles-sid-abc1234567890-filter-medium"),
            ("us", {
                let mut o = opts();
                o.zip = Some("90039".into());
                o
            }, "user@example.com-country-us-zip-90039-sid-abc1234567890-filter-medium"),
            ("gb", {
                let mut o = opts();
                o.isp = Some("BT".into());
                o
            }, "user@example.com-country-gb-isp-bt-sid-abc1234567890-filter-medium"),
            ("no", {
                let mut o = opts();
                o.mobile = true;
                o.ipv4_only = true;
                o.ttl = Some(500);
                o.norotate = true;
                o.speed_fast = true;
                o
            }, "user@example.com-country-no-type-mobile-ipv4-true-sid-abc1234567890-ttl-8m20s-filter-medium-speed-fast-norotate-true"),
            ("no", {
                let mut o = opts();
                o.rotating = true;
                o.ttl = Some(500);
                o.norotate = true;
                o
            }, "user@example.com-country-no-filter-medium"),
            ("no", {
                let mut o = opts();
                o.filter = "none".into();
                o
            }, "user@example.com-country-no-sid-abc1234567890"),
        ];
        for (loc_text, o, want) in cases {
            let loc = parse_location(loc_text).unwrap();
            assert_eq!(
                build_username("user@example.com", &loc, &o).unwrap(),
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
        let want = "user@example.com-country-no-sid-abc1234567890-ttl-8m20s-filter-medium";
        for pasted in [
            "user@example.com-ttl-8m20s-ipv4-true-speed-fast-norotate-true",
            "user@example.com-ipv4-true",
            "user@example.com-speed-fast",
            "user@example.com-norotate-true",
            "user@example.com-country-gb-isp-bt-sid-abc1234567890-filter-medium",
        ] {
            assert_eq!(build_username(pasted, &loc, &o).unwrap(), want, "{pasted}");
        }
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
}
