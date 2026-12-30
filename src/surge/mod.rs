//! Surge profile rendering and — the important part — **merging**.
//!
//! The Python original replaced the whole profile with a fixed template
//! (audit A1, reproduced): every unrelated proxy, group, rule, `[Host]`,
//! `[URL Rewrite]`, MITM setting was destroyed on four code paths. This module
//! instead:
//!
//! * owns only the lines between `# >>> surgechain managed block` and
//!   `# <<< surgechain managed block` markers (one region per section, plus a
//!   banner and the whole `[WireGuard mullvad]` section);
//! * preserves every unrelated line byte-for-byte;
//! * takes over the tool-owned artifacts of a legacy (Python-generated,
//!   marker-less) profile: the `[WireGuard mullvad]` section, the `Mullvad`
//!   and NodeMaven proxy lines, the `[General]` `dns-server`/`ipv6` keys and
//!   the three template rules — so re-running never duplicates entries;
//! * MERGES `tun-excluded-routes` into the user's own line (appends the relay
//!   /32, deduplicates) instead of replacing it;
//! * is idempotent: `merge(merge(x)) == merge(x)`;
//! * writes atomically, never wider than 0600 (audit A2: the profile holds the
//!   WireGuard private key and the NodeMaven password), with a stamped backup.
//!
//! Known limitation (documented, not silently "fixed"): if the user has their
//! own `FINAL,<policy>` rule, it precedes our managed `FINAL,Mullvad` and Surge
//! stops at the first FINAL — we warn and leave the user's rule untouched.

use std::path::{Path, PathBuf};

use crate::util::fs::{backup_with_stamp, mode_of, read_text, write_atomic, MODE_SECRET};
use crate::util::time::stamp_compact;
use crate::{
    log, Error, Result, DEFAULT_LOCAL_UDP, NODEMAVEN_HOST, NODEMAVEN_SOCKS_PORT, VERSION, WG_DNS,
    WG_POLICY_NAME,
};

pub const MARKER_OPEN: &str = "# >>> surgechain managed block";
pub const MARKER_CLOSE: &str = "# <<< surgechain managed block";

/// The WireGuard section name owned by the tool (`[WireGuard mullvad]`).
const WG_SECTION: &str = "WireGuard mullvad";
/// Max profile size we are willing to read (4 MiB).
const MAX_PROFILE: u64 = 4 * 1024 * 1024;

/// Everything the renderer needs. Slice 11 builds this from the persisted
/// state; keeping it a plain parameter struct makes the merger testable.
#[derive(Clone)]
pub struct ProfileParams {
    pub relay_hostname: String,
    pub relay_ipv4: String,
    pub relay_tcp_port: u16,
    pub relay_public_key: String,
    pub wg_private_key: String,
    pub wg_self_ip: String,
    pub wg_self_ip_v6: String,
    pub wg_dns: String,
    /// Opt-in `--dns-fallback`: [General] dns-server gets ", system" (the
    /// [WireGuard] section's dns-server stays tunnel-only).
    pub dns_fallback: bool,
    /// Leak guard (slice 50): DNS and WebRTC UDP ride the residential exit.
    /// Default ON; `--no-leak-guard` restores the pre-slice-50 rendering.
    pub leak_guard: bool,
    /// A records for `nm_host`, resolved at setup and pinned into [Host].
    /// Empty = no pin (dry run, opt-out, or resolution failed).
    pub nm_host_ips: Vec<String>,
    pub wg_mtu: u16,
    pub wg_device_id: String,
    pub bridge_listen_host: String,
    pub bridge_listen_port: u16,
    pub nm_proxy_name: String,
    pub nm_host: String,
    pub nm_port: u16,
    /// Proxy protocol for the NodeMaven policy (slice 57): socks5 (UDP via
    /// udp-relay) or http (TCP only; UDP sibling is slice 58).
    pub nm_transport: crate::nodemaven::Transport,
    pub nm_username: String,
    pub nm_password: String,
    pub nm_country_label: String,
    /// Full rule line(s); empty -> the default (Chrome + Thunderbird,
    /// include-children). A non-empty value replaces the default entirely.
    pub process_rule: String,
}

impl Default for ProfileParams {
    fn default() -> Self {
        Self {
            relay_hostname: String::new(),
            relay_ipv4: String::new(),
            relay_tcp_port: 443,
            relay_public_key: String::new(),
            wg_private_key: String::new(),
            wg_self_ip: String::new(),
            wg_self_ip_v6: String::new(),
            wg_dns: WG_DNS.to_string(),
            dns_fallback: false,
            leak_guard: true,
            nm_host_ips: Vec::new(),
            wg_mtu: 1280,
            wg_device_id: String::new(),
            bridge_listen_host: "127.0.0.1".to_string(),
            bridge_listen_port: DEFAULT_LOCAL_UDP,
            nm_proxy_name: String::new(),
            nm_host: NODEMAVEN_HOST.to_string(),
            nm_port: NODEMAVEN_SOCKS_PORT,
            nm_transport: crate::nodemaven::Transport::Socks5,
            nm_username: String::new(),
            nm_password: String::new(),
            nm_country_label: String::new(),
            process_rule: String::new(),
        }
    }
}

/// Manual `Debug`: the private key and the NodeMaven password must not leak
/// through `{:?}` in logs or panic messages.
impl std::fmt::Debug for ProfileParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileParams")
            .field("relay_hostname", &self.relay_hostname)
            .field("relay_ipv4", &self.relay_ipv4)
            .field("nm_proxy_name", &self.nm_proxy_name)
            .field("wg_private_key", &"<redacted>")
            .field("nm_password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl ProfileParams {
    fn process_rule_or_default(&self) -> String {
        if self.process_rule.trim().is_empty() {
            // Chrome AND Thunderbird ride the residential exit (user demand
            // 2026-12-30: the mail client must show the same UK IP as the
            // browser). include-children covers each app's helper processes.
            // Both lines point at the NodeMaven policy, so is_owned_rule
            // strips/re-renders them idempotently.
            format!(
                "PROCESS-NAME,/Applications/Google Chrome.app/,{},include-children\n\
                 PROCESS-NAME,/Applications/Thunderbird.app/,{},include-children",
                self.nm_proxy_name, self.nm_proxy_name
            )
        } else {
            self.process_rule.clone()
        }
    }

    fn relay_route(&self) -> String {
        format!("{}/32", self.relay_ipv4)
    }
}

fn validate(p: &ProfileParams) -> Result<()> {
    if p.nm_proxy_name.trim().is_empty() {
        return Err(Error::user("NodeMaven proxy name is empty"));
    }
    if p.relay_ipv4.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(Error::user(format!(
            "relay IPv4 address '{}' is not a valid IPv4 address",
            p.relay_ipv4
        )));
    }
    if p.relay_tcp_port == 0 || p.bridge_listen_port == 0 || p.nm_port == 0 {
        return Err(Error::user("ports must be non-zero"));
    }
    Ok(())
}

// ── Rendering (deterministic: no timestamps, so re-runs are byte-identical) ──

fn wrapped(body: Vec<String>) -> Vec<String> {
    let mut v = vec![format!("{MARKER_OPEN}\n")];
    v.extend(body);
    v.push(format!("{MARKER_CLOSE}\n"));
    v
}

fn banner(p: &ProfileParams) -> Vec<String> {
    let mut v = vec![
        "# ─────────────────────────────────────────────────────────────────────────────\n".into(),
        format!("# Managed by surgechain {VERSION} (Rust). Lines between the marker comments\n"),
        "# are rewritten on every setup/rotate/relay run; everything else is preserved.\n".into(),
    ];
    if p.wg_device_id == "dry-run" {
        v.push(
            "# !! DRY-RUN SAMPLE — the private key and tunnel IPs below are placeholders.\n".into(),
        );
        v.push(
            "#    Run `setup` without --dry-run to register a real device and get real ones.\n"
                .into(),
        );
    }
    v.push(format!(
        "# Chain: app → NodeMaven residential ({}) → Mullvad WireGuard → net\n",
        p.nm_country_label
    ));
    v.push(format!(
        "# WireGuard is carried over TCP {} to {} ({})\n",
        p.relay_tcp_port, p.relay_hostname, p.relay_ipv4
    ));
    v.push(format!(
        "# by the local udp2tcp shim on {}:{}.\n",
        p.bridge_listen_host, p.bridge_listen_port
    ));
    v.push("#\n# The shim MUST be running:  surgechain service start\n".into());
    v.push(
        "# ─────────────────────────────────────────────────────────────────────────────\n".into(),
    );
    v
}

fn general_block(p: &ProfileParams, include_routes: bool) -> Vec<String> {
    let mut v = vec![
        "# NOTE: Surge Mac 6.13.0 removed `loglevel` from profiles — it is ignored and\n".into(),
        "# dropped on save. Set it in More → Settings → Diagnostic Settings instead.\n".into(),
    ];
    if p.dns_fallback {
        v.push(
            "# --dns-fallback: the system resolvers answer CONCURRENTLY with the tunnel\n".into(),
        );
        v.push("# DNS and the first valid answer wins — the ISP sees the queries, and a\n".into());
        v.push("# poisoned answer could win. Opt-in, for networks where tunnel DNS alone\n".into());
        v.push("# cannot bootstrap.\n".into());
    }
    v.push(format!(
        "dns-server = {}{}\n",
        p.wg_dns,
        if p.dns_fallback { ", system" } else { "" }
    ));
    v.push("ipv6 = false\n".into());
    if p.leak_guard {
        v.push("# Leak guard: DNS and WebRTC UDP must exit at the residential proxy,\n".into());
        v.push(
            "# not at the Mullvad relay or the real network. --no-leak-guard opts out.\n".into(),
        );
        v.push("udp-policy-not-supported-behaviour = REJECT\n".into());
        v.push("hijack-dns = *:53\n".into());
        v.push("encrypted-dns-server = https://8.8.8.8/dns-query\n".into());
        v.push("encrypted-dns-follow-outbound-mode = true\n".into());
        v.push("icmp-forwarding = false\n".into());
        v.push("ipv6-vif = auto\n".into());
    }
    if include_routes {
        v.push(
            "# Keep the shim's own TCP socket out of the VIF, otherwise it loops forever.\n".into(),
        );
        v.push(
            "# (tun-excluded-routes only affects the VIF; the IP-CIDR DIRECT rule below\n".into(),
        );
        v.push(
            "#  covers the same traffic when it arrives through Surge's proxy listener.)\n".into(),
        );
        v.push(format!("tun-excluded-routes = {}\n", p.relay_route()));
    }
    v
}

fn proxy_block(p: &ProfileParams) -> Vec<String> {
    // SOCKS5 carries UDP (udp-relay=true, the WebRTC path). HTTP CONNECT does
    // not (Surge manual): the http policy is TCP-only; slice 58 adds a SOCKS5
    // sibling + PROTOCOL,STUN rule so WebRTC still rides the residential exit.
    let udp = if p.nm_transport == crate::nodemaven::Transport::Socks5 {
        ", udp-relay=true"
    } else {
        ""
    };
    let mut v = vec![
        format!("{WG_POLICY_NAME} = wireguard, section-name=mullvad\n"),
        format!(
            "{} = {}, {}, {}, {}, {}{}, underlying-proxy={}, block-quic=adaptive\n",
            p.nm_proxy_name,
            p.nm_transport.surge_type(),
            p.nm_host,
            p.nm_port,
            p.nm_username,
            p.nm_password,
            udp,
            WG_POLICY_NAME
        ),
    ];
    // HTTP mode: the http policy carries no UDP, so WebRTC STUN needs a SOCKS5
    // sibling on the gate's SOCKS5 port with the SAME credentials (same sticky
    // exit, user-confirmed). PROTOCOL,STUN routes WebRTC to it (rule_block).
    if p.nm_transport == crate::nodemaven::Transport::Http {
        v.push(format!(
            "{} = socks5, {}, {}, {}, {}, udp-relay=true, underlying-proxy={}, block-quic=adaptive\n",
            udp_sibling_name(&p.nm_proxy_name),
            p.nm_host,
            crate::NODEMAVEN_SOCKS_PORT,
            p.nm_username,
            p.nm_password,
            WG_POLICY_NAME
        ));
    }
    v
}

/// The SOCKS5 UDP sibling policy name for an HTTP-mode NodeMaven policy.
pub fn udp_sibling_name(proxy_name: &str) -> String {
    format!("{proxy_name}-UDP")
}

fn wireguard_section(p: &ProfileParams) -> Vec<String> {
    vec![
        format!("[{WG_SECTION}]\n"),
        format!("private-key = {}\n", p.wg_private_key),
        format!("self-ip     = {}\n", p.wg_self_ip),
        format!("self-ip-v6  = {}\n", p.wg_self_ip_v6),
        format!("dns-server  = {}\n", p.wg_dns),
        format!("mtu         = {}\n", p.wg_mtu),
        "# endpoint is the LOCAL shim, not the relay. The shim owns the TCP connection.\n".into(),
        format!(
            "peer = (public-key = {}, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = {}:{}, keepalive = 25)\n",
            p.relay_public_key, p.bridge_listen_host, p.bridge_listen_port
        ),
    ]
}

fn rule_block(p: &ProfileParams) -> Vec<String> {
    let mut v = vec![
        "# The obfuscator's TCP connection must go out directly, never into Mullvad.\n".into(),
        format!("IP-CIDR,{},DIRECT,no-resolve\n", p.relay_route()),
    ];
    // HTTP mode: WebRTC STUN must ride the SOCKS5 UDP sibling BEFORE the
    // process rules send it to the (UDP-less) http policy, where the leak
    // guard would REJECT it. Same credentials → same residential exit.
    if p.nm_transport == crate::nodemaven::Transport::Http {
        v.push(
            "# WebRTC STUN rides the SOCKS5 UDP sibling (the http policy carries no UDP).\n".into(),
        );
        v.push(format!(
            "PROTOCOL,STUN,{}\n",
            udp_sibling_name(&p.nm_proxy_name)
        ));
    }
    v.push(format!("{}\n", p.process_rule_or_default()));
    if p.leak_guard {
        v.push("# Encrypted DNS follows the rules (follow-outbound-mode=true) and rides\n".into());
        v.push("# the residential exit, like the browser's own Secure DNS traffic.\n".into());
        v.push(format!("PROTOCOL,DOH,{}\n", p.nm_proxy_name));
    }
    v.push(format!("FINAL,{WG_POLICY_NAME}\n"));
    v
}

/// [Host] pin for the proxy gate (slice 50). Surge falls back to DIRECT for
/// encrypted DNS whose matched proxy's server is a DOMAIN (loop guard); an
/// IP mapping keeps DoH on the residential exit. Omitted when opted out,
/// when the host is already an IP literal, or when no addresses resolved.
fn host_block(p: &ProfileParams) -> Vec<String> {
    if !p.leak_guard || p.nm_host_ips.is_empty() || p.nm_host.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    vec![
        "# Pin the proxy gate: encrypted DNS may only follow the outbound rules\n".into(),
        "# when the matched proxy's server is not a domain (Surge loop guard).\n".into(),
        format!("{} = {}\n", p.nm_host, p.nm_host_ips.join(", ")),
    ]
}

// ── Line/section helpers (lines keep their original endings) ────────────────

fn split_lines(s: &str) -> Vec<String> {
    s.split_inclusive('\n').map(str::to_string).collect()
}

/// `Some("General")` for `[General]`, etc.; comments are not sections.
fn section_name(line: &str) -> Option<String> {
    let t = line.trim();
    if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
        Some(t[1..t.len() - 1].trim().to_string())
    } else {
        None
    }
}

/// The next USER section header. Headers inside a managed region do not
/// count: when a region was just appended at EOF (the WireGuard section),
/// its internal header must not bound a user section's span — inserting
/// there would nest one managed block inside another, and Surge re-saving
/// such a file is how a closing marker gets dropped (field report
/// 2026-12-28).
fn next_header(lines: &[String], from: usize) -> usize {
    let mut in_block = false;
    for (i, l) in lines.iter().enumerate().skip(from) {
        let t = l.trim();
        if t == MARKER_OPEN {
            in_block = true;
        } else if t == MARKER_CLOSE {
            in_block = false;
        } else if !in_block && section_name(l).is_some() {
            return i;
        }
    }
    lines.len()
}

/// (header index, exclusive end) of the first section with this name.
fn section_span(lines: &[String], name: &str) -> Option<(usize, usize)> {
    let start = lines
        .iter()
        .position(|l| section_name(l).as_deref() == Some(name))?;
    Some((start, next_header(lines, start + 1)))
}

/// The key of a `key = value` line, ignoring comments and blanks.
fn key_of(line: &str) -> Option<&str> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
        return None;
    }
    t.split_once('=').map(|(k, _)| k.trim())
}

fn strip_managed(lines: &mut Vec<String>) -> Result<()> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_block = false;
    for l in lines.drain(..) {
        let t = l.trim();
        if t == MARKER_OPEN {
            // A second open before the close means a closing marker was
            // dropped mid-file: pairing this open with a LATER block's close
            // would silently swallow the user's lines between the blocks.
            if in_block {
                return Err(Error::user(
                    "unterminated surgechain managed block in the profile (a closing \
                     marker is missing); refusing to rewrite \
                     (restore the closing marker or the backup first)",
                ));
            }
            in_block = true;
            continue;
        }
        if in_block {
            if t == MARKER_CLOSE {
                in_block = false;
            }
            continue;
        }
        out.push(l);
    }
    if in_block {
        return Err(Error::user(
            "unterminated surgechain managed block in the profile; refusing to rewrite \
             (restore the closing marker or the backup first)",
        ));
    }
    *lines = out;
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum RouteMode {
    Merge,
    Strip,
}

/// Append (Merge) or remove (Strip) the relay /32 on the user's OWN
/// `tun-excluded-routes` line(s) in [General]; duplicates are consolidated
/// into the first line, which keeps its position and line ending.
fn handle_user_routes(lines: &mut Vec<String>, p: &ProfileParams, mode: RouteMode) {
    let mut idxs = Vec::new();
    let mut current: Option<String> = None;
    for (i, l) in lines.iter().enumerate() {
        if let Some(name) = section_name(l) {
            current = Some(name);
        } else if current.as_deref() == Some("General") && key_of(l) == Some("tun-excluded-routes")
        {
            idxs.push(i);
        }
    }
    if idxs.is_empty() {
        return;
    }
    let mut routes: Vec<String> = Vec::new();
    for &i in &idxs {
        let value = lines[i].split_once('=').map(|(_, v)| v).unwrap_or("");
        for r in value.split(',') {
            let r = r.trim();
            if !r.is_empty() && !routes.iter().any(|x| x == r) {
                routes.push(r.to_string());
            }
        }
    }
    let ours = p.relay_route();
    match mode {
        RouteMode::Merge => {
            if !routes.contains(&ours) {
                routes.push(ours);
            }
        }
        RouteMode::Strip => routes.retain(|r| *r != ours),
    }
    // Remove the extra lines first (higher indices), then rewrite the first.
    for &i in idxs[1..].iter().rev() {
        lines.remove(i);
    }
    let first = idxs[0];
    if routes.is_empty() {
        lines.remove(first);
    } else {
        let eol = if lines[first].ends_with("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        lines[first] = format!("tun-excluded-routes = {}{}", routes.join(", "), eol);
    }
}

/// Is this [Rule] line one the tool owns (from the Python template)?
fn is_owned_rule(t: &str, p: &ProfileParams) -> bool {
    let compact: String = t.split_whitespace().collect();
    if compact == format!("FINAL,{WG_POLICY_NAME}") {
        return true;
    }
    let f: Vec<&str> = t.split(',').map(str::trim).collect();
    if f.len() >= 3 && f[0] == "PROCESS-NAME" && f[2] == p.nm_proxy_name {
        return true;
    }
    if f.len() == 3 && f[0] == "PROTOCOL" && f[1] == "DOH" && f[2] == p.nm_proxy_name {
        return true;
    }
    if f.len() == 3
        && f[0] == "PROTOCOL"
        && f[1] == "STUN"
        && f[2] == udp_sibling_name(&p.nm_proxy_name)
    {
        return true;
    }
    f.len() == 4
        && f[0] == "IP-CIDR"
        && f[1] == p.relay_route()
        && f[2] == "DIRECT"
        && f[3] == "no-resolve"
}

/// Remove unmanaged tool-owned artifacts (legacy Python profiles have no
/// markers). Everything else stays byte-for-byte.
fn takeover(lines: &mut Vec<String>, p: &ProfileParams, mode: RouteMode) {
    handle_user_routes(lines, p, mode);
    let mut current: Option<String> = None;
    let mut i = 0;
    while i < lines.len() {
        if let Some(name) = section_name(&lines[i]) {
            if name == WG_SECTION {
                let end = next_header(lines, i + 1);
                lines.drain(i..end);
                current = None;
                continue;
            }
            current = Some(name);
            i += 1;
            continue;
        }
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            i += 1;
            continue;
        }
        let remove = match current.as_deref() {
            Some("Proxy") => key_of(&lines[i])
                .map(|k| k == WG_POLICY_NAME || k == p.nm_proxy_name)
                .unwrap_or(false),
            Some("General") => matches!(key_of(&lines[i]), Some("dns-server") | Some("ipv6")),
            Some("Rule") => is_owned_rule(t, p),
            _ => false,
        };
        if remove {
            lines.remove(i);
        } else {
            i += 1;
        }
    }
}

fn general_has_key(lines: &[String], key: &str) -> bool {
    let mut current: Option<String> = None;
    for l in lines {
        if let Some(name) = section_name(l) {
            current = Some(name);
        } else if current.as_deref() == Some("General") && key_of(l) == Some(key) {
            return true;
        }
    }
    false
}

fn warn_if_final_shadowed(lines: &[String]) {
    if let Some((start, end)) = section_span(lines, "Rule") {
        for l in &lines[start + 1..end] {
            let compact: String = l.split_whitespace().collect();
            if compact.starts_with("FINAL,") && compact != format!("FINAL,{WG_POLICY_NAME}") {
                log::warn(format!(
                    "your rule '{compact}' precedes surgechain's managed FINAL,{WG_POLICY_NAME}; \
                     Surge stops at the first FINAL, so traffic may not enter the chain"
                ));
            }
        }
    }
}

fn ensure_trailing_newline(lines: &mut [String]) {
    if let Some(last) = lines.last_mut() {
        if !last.ends_with('\n') {
            last.push('\n');
        }
    }
}

/// Append a whole managed region (section header + body) at EOF. The
/// separating blank line lives INSIDE the markers so stripping a region
/// removes it too — that is what makes repeated merges byte-identical.
fn append_managed(lines: &mut Vec<String>, body: Vec<String>) {
    ensure_trailing_newline(lines);
    let mut region = vec![format!("{MARKER_OPEN}\n")];
    if !lines.is_empty() {
        // Inside the markers: stripping the region removes the separator too.
        region.push("\n".to_string());
    }
    region.extend(body);
    region.push(format!("{MARKER_CLOSE}\n"));
    lines.extend(region);
}

/// Insert `body` (UNwrapped) as a managed region at the end of section
/// `name`, creating the section inside the markers when it does not exist.
fn insert_or_append(lines: &mut Vec<String>, name: &str, body: &[String]) {
    if let Some((_, end)) = section_span(lines, name) {
        let block = wrapped(body.to_vec());
        for (i, l) in block.iter().enumerate() {
            lines.insert(end + i, l.clone());
        }
    } else {
        let mut content = vec![format!("[{name}]\n")];
        content.extend(body.iter().cloned());
        append_managed(lines, content);
    }
}

// ── Public API ──────────────────────────────────────────────────────────────

/// Merge the managed blocks into an existing profile (possibly empty).
/// Pure and deterministic — the same inputs always produce the same bytes.
pub fn merge_profile(existing: &str, p: &ProfileParams) -> Result<String> {
    validate(p)?;
    let mut lines = split_lines(existing);
    strip_managed(&mut lines)?;
    takeover(&mut lines, p, RouteMode::Merge);
    let has_user_routes = general_has_key(&lines, "tun-excluded-routes");
    warn_if_final_shadowed(&lines);

    let ban = wrapped(banner(p));
    for (i, l) in ban.into_iter().enumerate() {
        lines.insert(i, l);
    }
    insert_or_append(&mut lines, "General", &general_block(p, !has_user_routes));
    insert_or_append(&mut lines, "Proxy", &proxy_block(p));
    append_managed(&mut lines, wireguard_section(p));
    insert_or_append(&mut lines, "Rule", &rule_block(p));
    let host = host_block(p);
    if !host.is_empty() {
        insert_or_append(&mut lines, "Host", &host);
    }
    Ok(lines.concat())
}

/// A complete standalone profile (what `show --conf-only` prints).
pub fn render_full(p: &ProfileParams) -> Result<String> {
    merge_profile("", p)
}

/// Remove everything the tool owns: marked regions plus unmanaged legacy
/// artifacts. The relay /32 is stripped from the user's `tun-excluded-routes`.
pub fn remove_managed(existing: &str, p: &ProfileParams) -> Result<String> {
    let mut lines = split_lines(existing);
    strip_managed(&mut lines)?;
    takeover(&mut lines, p, RouteMode::Strip);
    Ok(lines.concat())
}

/// Are the managed-block markers strictly alternating open→close? A dropped
/// closing marker must count as corruption even when a later block's close
/// would "balance" the raw marker count — pairing across blocks swallows the
/// user's lines between them. A stray close outside a block is corruption
/// too (Surge mangled the file), though it is harmless to strip.
fn managed_blocks_balanced(content: &str) -> bool {
    let mut in_block = false;
    for l in split_lines(content) {
        let t = l.trim();
        if t == MARKER_OPEN {
            if in_block {
                return false;
            }
            in_block = true;
        } else if t == MARKER_CLOSE {
            if !in_block {
                return false;
            }
            in_block = false;
        }
    }
    !in_block
}

/// The newest sibling backup (`<name>.bak-<stamp>[-N]`) whose managed blocks
/// are balanced. The stamp is fixed-width `YYYYMMDD-HHMMSS`, so a lexical
/// sort is chronological; the `-N` duplicate suffix sorts after its base.
/// Used to rebuild a corrupted live profile from the tool's own last-good
/// copy instead of dead-ending (field report 2026-12-28: Surge rewrote the
/// profile and dropped a closing marker, so `relay` refused to rewrite).
fn newest_clean_backup(path: &Path) -> Option<(PathBuf, String)> {
    let name = path.file_name()?.to_string_lossy().to_string();
    let prefix = format!("{name}.bak-");
    let dir = path.parent()?;
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .map(|n| n.to_string_lossy().starts_with(&prefix))
                    .unwrap_or(false)
        })
        .collect();
    candidates.sort();
    candidates.reverse();
    for cand in candidates {
        if let Ok(content) = read_text(&cand, MAX_PROFILE) {
            if managed_blocks_balanced(&content) {
                return Some((cand, content));
            }
        }
    }
    None
}

/// Merge + backup + atomic write. The file mode is preserved but NEVER wider
/// than 0600 (it contains the private key and the proxy password); a new file
/// is created 0600. Returns the backup path when one was made.
///
/// If the live profile's managed block is unterminated (an external editor —
/// Surge on save/activate — dropped a closing marker), recover from the
/// newest balanced backup rather than refusing: the corrupted live file is
/// still backed up before the overwrite, so nothing the user wrote is lost.
pub fn write_profile(path: &Path, p: &ProfileParams) -> Result<Option<PathBuf>> {
    let existed = path.exists();
    let existing = if existed {
        read_text(path, MAX_PROFILE)?
    } else {
        String::new()
    };
    let merged = if existed && !managed_blocks_balanced(&existing) {
        match newest_clean_backup(path) {
            Some((bak, base)) => {
                log::warn(format!(
                    "the profile's managed block is unterminated (Surge may have rewritten it on \
                     save); rebuilding from the last-good backup {} — the corrupted file is backed \
                     up too, so your own edits are recoverable",
                    bak.display()
                ));
                merge_profile(&base, p)?
            }
            None => merge_profile(&existing, p)?,
        }
    } else {
        merge_profile(&existing, p)?
    };
    let old_mode = mode_of(path).unwrap_or(MODE_SECRET);
    let backup = if existed {
        Some(backup_with_stamp(path, &stamp_compact(), old_mode)?)
    } else {
        None
    };
    write_atomic(path, merged.as_bytes(), old_mode & MODE_SECRET)?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_parsing() {
        assert_eq!(section_name("[General]\n").as_deref(), Some("General"));
        assert_eq!(
            section_name("  [WireGuard mullvad]  \n").as_deref(),
            Some("WireGuard mullvad")
        );
        assert_eq!(section_name("# [General]\n"), None);
        assert_eq!(section_name("IP-CIDR,1.2.3.4/32,DIRECT\n"), None);
    }

    #[test]
    fn key_parsing_ignores_comments() {
        assert_eq!(key_of("dns-server = 1.1.1.1\n"), Some("dns-server"));
        assert_eq!(key_of("# dns-server = x\n"), None);
        assert_eq!(key_of("; comment\n"), None);
        assert_eq!(key_of("\n"), None);
    }

    #[test]
    fn owned_rules_recognized() {
        let p = ProfileParams {
            nm_proxy_name: "NodeMaven-GB".into(),
            relay_ipv4: "176.125.235.72".into(),
            ..Default::default()
        };
        assert!(is_owned_rule("FINAL,Mullvad", &p));
        assert!(is_owned_rule(" FINAL , Mullvad ", &p));
        assert!(!is_owned_rule("FINAL,MyProxy", &p));
        assert!(is_owned_rule(
            "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-GB,include-children",
            &p
        ));
        assert!(is_owned_rule(
            "PROCESS-NAME,/Applications/Thunderbird.app/,NodeMaven-GB,include-children",
            &p
        ));
        assert!(is_owned_rule("PROTOCOL,STUN,NodeMaven-GB-UDP", &p));
        assert!(!is_owned_rule("PROTOCOL,STUN,OtherProxy-UDP", &p));
        assert!(!is_owned_rule(
            "PROCESS-NAME,/Applications/Safari.app/,OtherProxy",
            &p
        ));
        assert!(is_owned_rule(
            "IP-CIDR,176.125.235.72/32,DIRECT,no-resolve",
            &p
        ));
        assert!(!is_owned_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", &p));
    }

    #[test]
    fn default_process_rule_covers_chrome_and_thunderbird() {
        let p = ProfileParams {
            nm_proxy_name: "NodeMaven-GB".into(),
            ..Default::default()
        };
        let default = p.process_rule_or_default();
        assert!(default.contains(
            "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-GB,include-children"
        ));
        assert!(default
            .contains("PROCESS-NAME,/Applications/Thunderbird.app/,NodeMaven-GB,include-children"));
        // An explicit override replaces the default entirely.
        let overridden = ProfileParams {
            process_rule: "PROCESS-NAME,/Applications/Firefox.app/,NodeMaven-GB".into(),
            ..p.clone()
        };
        let rule = overridden.process_rule_or_default();
        assert!(rule.contains("Firefox"));
        assert!(!rule.contains("Thunderbird"));
    }

    #[test]
    fn unterminated_marker_is_refused() {
        let p = ProfileParams {
            nm_proxy_name: "NM".into(),
            relay_ipv4: "1.2.3.4".into(),
            ..Default::default()
        };
        let bad = format!("[General]\n{MARKER_OPEN}\ndns-server = x\n");
        let e = merge_profile(&bad, &p).unwrap_err();
        assert!(e.is_user_error());
        assert!(e.to_string().contains("unterminated"));
    }

    #[test]
    fn validation_rejects_bad_params() {
        let mut p = ProfileParams {
            nm_proxy_name: "NM".into(),
            relay_ipv4: "not-an-ip".into(),
            ..Default::default()
        };
        assert!(merge_profile("", &p).unwrap_err().is_user_error());
        p.relay_ipv4 = "1.2.3.4".into();
        p.nm_proxy_name = " ".into();
        assert!(merge_profile("", &p).unwrap_err().is_user_error());
    }

    fn guard_params() -> ProfileParams {
        ProfileParams {
            nm_proxy_name: "NM".into(),
            relay_ipv4: "1.2.3.4".into(),
            ..Default::default()
        }
    }

    #[test]
    fn leak_guard_defaults_on_and_opt_out_restores_old_keys() {
        let mut p = guard_params();
        assert!(p.leak_guard, "the guard must be ON by default");
        let on = render_full(&p).unwrap();
        for key in [
            "udp-policy-not-supported-behaviour = REJECT",
            "hijack-dns = *:53",
            "encrypted-dns-server = https://8.8.8.8/dns-query",
            "encrypted-dns-follow-outbound-mode = true",
            "icmp-forwarding = false",
            "ipv6-vif = auto",
            "PROTOCOL,DOH,NM",
        ] {
            assert!(on.contains(key), "missing: {key}");
        }
        p.leak_guard = false;
        let off = render_full(&p).unwrap();
        for key in [
            "udp-policy-not-supported-behaviour",
            "hijack-dns",
            "encrypted-dns-server",
            "encrypted-dns-follow-outbound-mode",
            "icmp-forwarding",
            "ipv6-vif",
            "PROTOCOL,DOH",
        ] {
            assert!(!off.contains(key), "opt-out must drop: {key}");
        }
    }

    #[test]
    fn host_pin_needs_guard_ips_and_a_domain() {
        let mut p = guard_params();
        assert!(host_block(&p).is_empty(), "no resolved IPs -> no pin");
        p.nm_host_ips = vec!["203.0.113.7".into(), "203.0.113.8".into()];
        let block = host_block(&p).concat();
        assert!(block.contains("gate.nodemaven.com = 203.0.113.7, 203.0.113.8"));
        p.leak_guard = false;
        assert!(host_block(&p).is_empty(), "opt-out -> no pin");
        p.leak_guard = true;
        p.nm_host = "198.51.100.9".into();
        assert!(host_block(&p).is_empty(), "an IP-literal host needs no pin");
    }

    #[test]
    fn doh_rule_is_owned() {
        let p = guard_params();
        assert!(is_owned_rule("PROTOCOL,DOH,NM", &p));
        assert!(is_owned_rule(" PROTOCOL , DOH , NM ", &p));
        assert!(!is_owned_rule("PROTOCOL,DOH,Other", &p));
        assert!(!is_owned_rule("PROTOCOL,QUIC,NM", &p));
    }
}
