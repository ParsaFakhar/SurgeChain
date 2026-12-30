//! Command implementations. Python's `cmd_*` functions, with the audit fixes
//! wired in: state is atomic+0600 (A5), profile writes merge inside managed
//! markers (A1/A2), eviction is explicit+confirmed (A7/A8), and every failure
//! is a `Result` — only `main` picks an exit code (A13).

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rand_core::OsRng;

use crate::cli::{
    BridgeArgs, Command, ConfigAction, ConfigArgs, ConfigInitArgs, ConfigShowArgs, DevicesArgs,
    DoctorArgs, EvictArgs, LocationsArgs, RelayArgs, RotateArgs, SetupArgs, ShowArgs, VerifyArgs,
};
use crate::config;
use crate::crypto::x25519::Keypair;
use crate::mullvad::{self, Device, Mullvad, RegisterOptions, Relay, RelayList, WireGuardSection};
use crate::nodemaven::{self, UsernameOptions};
use crate::relay::{pick_relay, pick_relay_avoiding};
use crate::state::{self, State};
use crate::surge::{self, ProfileParams};
use crate::tun;
use crate::util::time::now_rfc3339;
use crate::wg::probe::{self, ProbeConfig};
use crate::{log, Error, Result, UDP2TCP_PORTS, VERSION, WG_DNS};

/// Dispatch. Returns the process exit code (Python: verify exits 2 on a
/// failed check, everything else 0; errors map to 1 in `main`).
pub fn run(cmd: Command) -> Result<i32> {
    match cmd {
        Command::Setup(a) => {
            let dir = state::expand_tilde(&a.common.state_dir);
            match setup(*a) {
                Ok(code) => Ok(code),
                Err(e) => {
                    // A failed setup must not leave the chain down when a
                    // previous state.json exists: bring the shim up here
                    // instead of making the user run `service install` by
                    // hand (field report 2026-12-24). No-op without state.
                    if let Err(se) = crate::service::ensure(&dir) {
                        log::warn(format!("service self-heal after the failed setup: {se}"));
                    }
                    setup_network_hint(&dir, &e);
                    Err(e)
                }
            }
        }
        Command::Install(a) => crate::install::run(&a),
        Command::Rotate(a) => rotate(a),
        Command::Relay(a) => relay(a),
        Command::Verify(a) => verify_cmd(a),
        Command::Devices(a) => devices(a),
        Command::Evict(a) => evict(a),
        Command::Locations(a) => locations(a),
        Command::Show(a) => show(a),
        Command::Service(a) => {
            crate::service::ctl(a.action.as_str(), &state::expand_tilde(&a.state_dir))?;
            Ok(0)
        }
        Command::Bridge(a) => bridge(a),
        Command::Doctor(a) => doctor(a),
        Command::Config(a) => config_cmd(a),
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/// Interactive fallback, only on a real terminal (Python `ask`: pipes/cron/
/// LaunchAgents never hang). Secrets use `stty -echo` best-effort; if echo
/// cannot be disabled we refuse rather than read a password in the clear.
fn ask(label: &str, secret: bool) -> Option<String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return None;
    }
    let mut echo_off = false;
    if secret {
        let off = std::process::Command::new("stty").arg("-echo").status();
        if !matches!(off, Ok(s) if s.success()) {
            log::warn(
                "cannot disable terminal echo; pass the value via flag or environment instead",
            );
            return None;
        }
        echo_off = true;
    }
    eprint!("{label}: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if echo_off {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    match read {
        Ok(_) => Some(line.trim().to_string()).filter(|s| !s.is_empty()),
        Err(_) => None,
    }
}

fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for tok in spec.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let p: u16 = t
            .parse()
            .map_err(|_| Error::user(format!("invalid TCP port '{t}'")))?;
        if p == 0 {
            return Err(Error::user("TCP port 0 is not valid"));
        }
        ports.push(p);
    }
    if ports.is_empty() {
        return Err(Error::user("--tcp-ports needs at least one port"));
    }
    Ok(ports)
}

fn socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| Error::with_source(format!("resolving {host}:{port}"), e))?
        .next()
        .ok_or_else(|| Error::user(format!("no address for {host}:{port}")))
}

fn params_from_state(s: &State) -> ProfileParams {
    ProfileParams {
        relay_hostname: s.relay.hostname.clone(),
        relay_ipv4: s.relay.ipv4.clone(),
        relay_tcp_port: s.relay.tcp_port,
        relay_public_key: s.relay.public_key.clone(),
        wg_private_key: s.wireguard.private_key.clone(),
        wg_self_ip: s.wireguard.self_ip.clone(),
        wg_self_ip_v6: s.wireguard.self_ip_v6.clone(),
        wg_dns: s.wireguard.dns.clone(),
        dns_fallback: s.dns_fallback,
        leak_guard: s.leak_guard,
        nm_host_ips: s.nodemaven.host_ips.clone(),
        wg_mtu: s.wireguard.mtu,
        wg_device_id: s.wireguard.device_id.clone().unwrap_or_default(),
        bridge_listen_host: s.bridge.listen_host.clone(),
        bridge_listen_port: s.bridge.listen_port,
        nm_proxy_name: s.nodemaven.proxy_name.clone(),
        nm_host: s.nodemaven.host.clone(),
        nm_port: s.nodemaven.port,
        nm_transport: s.nodemaven.transport,
        nm_username: s.nodemaven.username.clone(),
        nm_password: s.nodemaven.password.clone(),
        nm_country_label: s.nodemaven.location_label.clone(),
        process_rule: s.process_rule.clone().unwrap_or_default(),
    }
}

/// Merge the managed block into the configured profile, if any (A1: never
/// replace the file wholesale).
/// Rewrite the profile in `state.json` (merge + backup). Used by `doctor --fix`
/// when the profile belongs to a device or relay the state has moved past.
pub fn rewrite_profile(state_dir: &Path) -> Result<()> {
    let s = state::load(state_dir)?;
    rewrite_conf(&s)
}

fn rewrite_conf(s: &State) -> Result<()> {
    if s.leak_guard
        && s.nodemaven.host_ips.is_empty()
        && s.nodemaven.host.parse::<std::net::IpAddr>().is_err()
    {
        log::warn(format!(
            "no [Host] pin saved for {} — encrypted DNS may fall back to DIRECT; \
             run `surgechain setup` again to resolve and pin it",
            s.nodemaven.host
        ));
    }
    if let Some(conf) = &s.conf_path {
        let path = state::expand_tilde(conf);
        let backup = surge::write_profile(&path, &params_from_state(s))?;
        match backup {
            Some(b) => log::info(format!(
                "rewrote {} (backup: {})",
                path.display(),
                b.file_name().unwrap_or_default().to_string_lossy()
            )),
            None => log::info(format!("rewrote {}", path.display())),
        }
    }
    Ok(())
}

/// Commit a relay/session change: rewrite the Surge profile FIRST, save
/// state.json only after the rewrite succeeded. The old save-first order
/// let a failed rewrite diverge state.json (new relay) from the profile
/// (old peer): the shim restarted onto the new relay while Surge kept the
/// old one, and the chain broke (field report 2026-12-28). On failure
/// nothing is saved and the chain stays on the old relay/session.
pub fn commit_conf_then_state(dir: &Path, s: &State) -> Result<()> {
    rewrite_conf(s)?;
    state::save(dir, s)
}

/// Python `_verify`: WireGuard probe through the shim + NodeMaven egress
/// check + the slice-51 UDP-relay probe. `quick` skips the data-plane DNS
/// wait, the proxy check and the UDP check.
fn verify(
    s: &State,
    timeout: f64,
    no_wg_check: bool,
    no_proxy_check: bool,
    no_udp_check: bool,
    quick: bool,
) -> bool {
    let mut ok = true;
    let mut tcp_exit: Option<String> = None;
    if !no_wg_check {
        log::info("  [1/4] WireGuard handshake: local shim → relay, over TCP");
        log::info("  · probing with the profile's own key: if Surge is already running");
        log::info("    this profile, the probe takes over the session for a moment and");
        log::info("    Surge re-handshakes right after. --no-wg-check skips the probe.");
        let listen = match socket_addr(&s.bridge.listen_host, s.bridge.listen_port) {
            Ok(a) => a,
            Err(e) => {
                log::error(e);
                return false;
            }
        };
        let self_ip = match s.wireguard.self_ip.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            Err(_) => {
                log::error(format!(
                    "state self_ip '{}' is not an IPv4 address",
                    s.wireguard.self_ip
                ));
                return false;
            }
        };
        let dns_server = s
            .wireguard
            .dns
            .parse::<Ipv4Addr>()
            .unwrap_or_else(|_| WG_DNS.parse().expect("WG_DNS is a literal IPv4"));
        let cfg = ProbeConfig {
            listen,
            private_key: s.wireguard.private_key.clone(),
            peer_public_key: s.relay.public_key.clone(),
            self_ip,
            dns_server,
            dns_name: "mullvad.net".to_string(),
            timeout: Duration::from_secs_f64(timeout.max(0.1)),
            want_data: !quick,
        };
        let res = probe::probe(&cfg);
        if res.handshake {
            let rtt = res.rtt.map(|d| d.as_millis()).unwrap_or(0);
            log::ok(format!(
                "WireGuard handshake over TCP {} ({rtt} ms)",
                s.relay.tcp_port
            ));
            if let Some(dns) = res.dns {
                log::ok(format!(
                    "[2/4] data plane: DNS through the tunnel answered {dns}"
                ));
            } else if let Some(err) = res.error {
                log::warn(err);
                ok = false;
            }
        } else {
            log::error(res.error.unwrap_or_else(|| "handshake failed".into()));
            log::info("    is the shim running?  surgechain service start");
            log::info("    try another port:     surgechain relay --tcp-ports 80,443,5001");
            log::info("    is the Mullvad app connected? QUIT it: two WireGuard clients on one");
            log::info("    Mac fight over the default route and its kill switch can blackhole");
            log::info("    the shim's TCP connection to the relay.");
            ok = false;
        }
    }
    if !quick && !no_proxy_check {
        log::info("  [3/4] NodeMaven credentials (through Mullvad when Surge is up)");
        let nm = &s.nodemaven;
        let res = nm_check_routed(
            &nm.username,
            &nm.password,
            &nm.host,
            nm.port,
            Duration::from_secs(25),
            nm.transport,
        );
        if res.ok {
            tcp_exit = res.ip.clone();
            log::ok(format!(
                "NodeMaven reachable, exit IP {} — {}",
                res.ip.unwrap_or_default(),
                res.detail.clone().unwrap_or_default()
            ));
            let want = nm.location.country.to_uppercase();
            if let Some(detail) = &res.detail {
                if !detail.is_empty() && !detail.starts_with(&want) {
                    log::info(format!(
                        "    (asked for {}; verify the geo above)",
                        nm.location_label
                    ));
                }
            }
        } else {
            log::error(format!(
                "NodeMaven: {} [{:?}]",
                res.detail.clone().unwrap_or_default(),
                res.kind
            ));
            if let Some(hint) = res.hint() {
                log::info(format!("    {hint}"));
            }
            if res.kind == nodemaven::CheckKind::Auth {
                log::info(format!("    the username sent was: {}", nm.username));
                log::info(format!("    the password was {} chars", nm.password.len()));
            }
            ok = false;
        }
    }
    if !quick && !no_proxy_check && !no_udp_check {
        log::info("  [4/4] UDP relay (the WebRTC path): SOCKS5 UDP ASSOCIATE + DNS whoami");
        let u = udp_check_routed(&s.nodemaven, Duration::from_secs(20));
        if u.ok {
            let ip = u.exit_ip.clone().unwrap_or_default();
            log::ok(format!(
                "UDP relay works, exit IP {ip} ({})",
                u.detail.clone().unwrap_or_default()
            ));
            match &tcp_exit {
                Some(t) if *t == ip => {
                    log::ok(
                        "UDP exit matches the TCP exit — WebRTC rides the same residential peer",
                    );
                }
                Some(t) => {
                    log::warn(format!(
                        "UDP exit {ip} DIFFERS from the TCP exit {t}: the residential UDP peer \
                         is not the TCP peer (sticky substitution or a separate UDP pool)"
                    ));
                    let geo = nm_check_routed_with_target_transport(
                        &s.nodemaven.username,
                        &s.nodemaven.password,
                        &s.nodemaven.host,
                        s.nodemaven.port,
                        Duration::from_secs(25),
                        &format!("https://ipinfo.io/{ip}/json"),
                        s.nodemaven.transport,
                    );
                    if geo.ok {
                        log::info(format!(
                            "    UDP exit geo: {ip} — {}",
                            geo.detail.clone().unwrap_or_default()
                        ));
                        let want = s.nodemaven.location.country.to_uppercase();
                        if let Some(d) = &geo.detail {
                            if !d.is_empty() && !d.starts_with(&want) {
                                log::warn(format!(
                                    "    the UDP exit is NOT in {} — WebRTC would show a \
                                     different country",
                                    s.nodemaven.location_label
                                ));
                                ok = false;
                            }
                        }
                    }
                }
                None => {}
            }
        } else {
            log::error(format!(
                "UDP relay: {} [{:?}]",
                u.detail.clone().unwrap_or_default(),
                u.kind
            ));
            if let Some(hint) = u.hint() {
                log::info(format!("    {hint}"));
            }
            ok = false;
        }
    }
    ok
}

/// E9 (partial): non-destructive liveness — a plain TCP connect to each
/// configured relay port. No handshake, no session takeover, no data sent.
fn tcp_liveness(s: &State, timeout: f64) -> bool {
    let ip: IpAddr = match s.relay.ipv4.parse() {
        Ok(ip) => ip,
        Err(_) => {
            log::error(format!(
                "state relay.ipv4 '{}' does not parse",
                s.relay.ipv4
            ));
            return false;
        }
    };
    let ports = if s.bridge.tcp_ports.is_empty() {
        vec![s.relay.tcp_port]
    } else {
        s.bridge.tcp_ports.clone()
    };
    let mut ok = false;
    for port in ports {
        let addr = SocketAddr::new(ip, port);
        let t = Duration::from_secs_f64(timeout.max(0.1));
        match std::net::TcpStream::connect_timeout(&addr, t) {
            Ok(_) => {
                log::ok(format!(
                    "TCP {port} reachable (liveness only — no handshake, no session takeover)"
                ));
                ok = true;
            }
            Err(e) => log::warn(format!("TCP {port}: {e}")),
        }
    }
    ok
}

/// The account setup already saved: flag/env → state.json → config.json →
/// prompt. Field report 2026-12-28: `devices` asked for the account number
/// although setup had stored it, then died on a bare direct dial.
fn account_or_ask(common: &crate::cli::CommonArgs) -> Result<String> {
    if let Some(a) = common
        .mullvad_account
        .clone()
        .filter(|s| !s.trim().is_empty())
    {
        return Ok(a);
    }
    let dir = state::expand_tilde(&common.state_dir);
    if let Ok(s) = state::load(&dir) {
        if let Some(a) = s.mullvad_account.filter(|a| !a.trim().is_empty()) {
            log::info("  account: the one setup saved (state.json)");
            return Ok(a);
        }
    }
    if let Some(c) = config::load(&dir)? {
        if let Some(a) = c.mullvad_account.filter(|a| !a.trim().is_empty()) {
            log::info("  account: the one `config init` saved (config.json)");
            return Ok(a);
        }
    }
    ask("Mullvad account number (16 digits)", false).ok_or_else(|| {
        Error::user("Mullvad account required: --mullvad-account or MULLVAD_ACCOUNT")
    })
}

fn nm_opts(nm: &crate::cli::NmArgs, sid: String) -> UsernameOptions {
    UsernameOptions {
        sid: Some(sid),
        isp: nm.isp.clone(),
        zip: nm.zip.clone(),
        filter: nm.filter.clone(),
        speed_fast: nm.speed_fast,
        mobile: nm.mobile,
        ipv4_only: nm.ipv4_only,
        ttl: nm.ttl,
        norotate: nm.norotate,
        rotating: nm.rotating,
    }
}

// ── commands ────────────────────────────────────────────────────────────────

fn setup(mut a: SetupArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    // Saved defaults fill whatever the command line left out. The six-flag
    // line was retyped every run and a typo in it is exactly what the
    // gateway answered 0x01 to (field report, 2026-12-23).
    if let Some(c) = config::load(&dir)? {
        apply_config(&mut a, c);
    }
    // A full `--proxy host:port:user:pass` is the source of truth: it fills
    // the host/port/credentials and the targeting template parsed from the
    // username tokens (slice 57). An explicit --sid still wins over the
    // pasted sid so the user can pin a session.
    let parsed = match a.nm.proxy.as_deref() {
        Some(p) => Some(nodemaven::parse_proxy_string(p)?),
        None => None,
    };
    if let Some(pp) = &parsed {
        a.nm.nm_host = pp.host.clone();
        a.nm.nm_port = pp.port;
        a.nm.nm_user = Some(pp.base.clone());
        a.nm.nm_pass = Some(pp.password.clone());
        a.location = Some(pp.location.raw.clone());
        a.nm.isp = pp.options.isp.clone();
        a.nm.zip = pp.options.zip.clone();
        a.nm.filter = pp.options.filter.clone();
        a.nm.speed_fast = pp.options.speed_fast;
        a.nm.mobile = pp.options.mobile;
        a.nm.ipv4_only = pp.options.ipv4_only;
        a.nm.ttl = pp.options.ttl;
        a.nm.norotate = pp.options.norotate;
        a.nm.rotating = pp.options.rotating;
        if a.nm.sid.is_none() {
            a.nm.sid = pp.options.sid.clone();
        }
        log::info(format!(
            "  full proxy: {}:{} ({})",
            pp.host,
            pp.port,
            pp.transport.surge_type()
        ));
    }
    let transport = match a.nm.proxy_transport.as_deref() {
        Some("http") => nodemaven::Transport::Http,
        Some("socks5") => nodemaven::Transport::Socks5,
        _ => parsed
            .as_ref()
            .map(|p| p.transport)
            .unwrap_or_else(|| nodemaven::Transport::from_port(a.nm.nm_port)),
    };
    // Two layers, checked apart. A machine with no DNS used to fail every
    // command with a different-looking error four steps later (field report,
    // 2026-12-24 09:12), so that state is named here and nowhere else.
    if !a.dry_run {
        let api = crate::net::health::resolve("api.mullvad.net", 443);
        let nm = crate::net::health::resolve(crate::NODEMAVEN_HOST, crate::NODEMAVEN_SOCKS_PORT);
        if !api.ok() && !nm.ok() {
            log::step("network preconditions");
            log::warn(format!("  DNS {}", api.summary()));
            log::warn(format!("  DNS {}", nm.summary()));
            return Err(Error::user(
                "this Mac resolves neither api.mullvad.net nor the NodeMaven gateway, so \
                 nothing can work yet. If the Mullvad app is switched on it has not \
                 finished connecting: its kill switch points the resolver at 10.64.0.1, \
                 which only answers inside its tunnel. Wait for 'Connected', then check: \
                 curl -sS -m 10 https://am.i.mullvad.net/json",
            ));
        }
        if !api.ok() {
            log::warn(format!(
                "  api.mullvad.net does not resolve here ({}); the NodeMaven route may \
                 still work",
                api.error.clone().unwrap_or_default()
            ));
        }
    }
    let mut account = a.common.mullvad_account.clone();
    if account.is_none() && !a.dry_run {
        account = ask("Mullvad account number (16 digits)", false);
    }
    let location = a
        .location
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ask("Residential location (e.g. Norway or Norway/Oslo)", false))
        .ok_or_else(|| Error::user("--location is required, e.g. --location 'Norway/Oslo'"))?;
    // A dry run never talks to the gateway, so it must not demand (or print)
    // real credentials - and it must not prompt for them either. The password
    // is a placeholder even when the saved config knows the real one: this
    // sample ends up in terminals and issue reports.
    let (nm_user, nm_pass) = if a.dry_run {
        (
            a.nm.nm_user
                .clone()
                .unwrap_or_else(|| "your_proxy_username".into()),
            "your_proxy_password".to_string(),
        )
    } else {
        let user =
            a.nm.nm_user
                .clone()
                .or_else(|| ask("NodeMaven username", false));
        let pass =
            a.nm.nm_pass
                .clone()
                .or_else(|| ask("NodeMaven password", true));
        match (user, pass) {
            (Some(u), Some(p)) => (u, p),
            _ => {
                return Err(Error::user(
                    "NodeMaven credentials required: --nm-user and --nm-pass \
                     (or NODEMAVEN_USER / NODEMAVEN_PASS)",
                ))
            }
        }
    };
    let loc = match &parsed {
        Some(pp) => pp.location.clone(),
        None => nodemaven::parse_location(&location)?,
    };

    // Credential preflight BEFORE a Mullvad device is registered. A login the
    // gateway answers 0x01 to used to surface only after the profile had been
    // written, which reads as "the tunnel is broken" instead of "the username
    // is wrong" (field report, 2026-12-23).
    let login = nodemaven::normalize_login(&nm_user);
    if let Some(note) = &login.note {
        log::info(format!("  {note}"));
    }
    // With a full --proxy, the parsed template is the session options (rotate
    // keeps it); otherwise they come from this invocation's flags.
    let (sid, opts) = match &parsed {
        Some(pp) => {
            let mut o = pp.options.clone();
            let sid =
                a.nm.sid
                    .clone()
                    .or_else(|| o.sid.clone())
                    .unwrap_or_else(nodemaven::new_sid);
            o.sid = Some(sid.clone());
            (sid, o)
        }
        None => {
            let sid = a.nm.sid.clone().unwrap_or_else(nodemaven::new_sid);
            (sid.clone(), nm_opts(&a.nm, sid))
        }
    };
    let username = nodemaven::build_username(&login.value, &loc, &opts)?;
    log::info(format!("  NodeMaven username: {username}"));
    if !a.nm.no_proxy_check && !a.dry_run {
        log::step("checking NodeMaven credentials (before the device is registered)");
        let res = nm_check_routed(
            &username,
            &nm_pass,
            &a.nm.nm_host,
            a.nm.nm_port,
            Duration::from_secs(25),
            transport,
        );
        match res.kind {
            nodemaven::CheckKind::Ok => log::ok(format!(
                "  auth ok, exit {} - {}",
                res.ip.clone().unwrap_or_default(),
                res.detail.clone().unwrap_or_default()
            )),
            nodemaven::CheckKind::Auth => {
                log::error(format!("  {}", res.detail.clone().unwrap_or_default()));
                if let Some(hint) = res.hint() {
                    log::info(format!("  {hint}"));
                }
                return Err(Error::user(
                    "NodeMaven credentials were refused; nothing was registered and no profile \
                     was written. Fix the credentials, or pass --no-proxy-check to skip this test.",
                ));
            }
            kind => {
                // No answer is not proof of bad credentials: warn and continue.
                log::warn(format!(
                    "  {} ({:?}) - continuing; the profile is still worth writing",
                    res.detail.clone().unwrap_or_default(),
                    kind
                ));
                if let Some(hint) = res.hint() {
                    log::info(format!("  {hint}"));
                }
            }
        }
    }

    // Relay list BEFORE the device: it is the only API call that needs no
    // account, so a network that blocks api.mullvad.net must fail here rather
    // than after a device slot has been spent.
    let mut api: Option<Mullvad> = None;
    let relay_data = if a.dry_run {
        match &a.relay_cache {
            Some(path) => crate::relay::load_cache_file(&state::expand_tilde(path))?,
            None => {
                log::info("  dry run: placeholder relay; api.mullvad.net is not contacted");
                placeholder_relays()
            }
        }
    } else if let Some(path) = &a.relay_cache {
        // Explicit offline list: no API fetch for the relays. Device
        // registration still needs the API (direct, or --api-proxy).
        log::info(format!("  relays: {path} (no API fetch for the list)"));
        api = Some(Mullvad::with_defaults(
            account.as_deref(),
            a.common.api_proxy.as_deref(),
        )?);
        crate::relay::load_cache_file(&state::expand_tilde(path))?
    } else {
        // The *full* NodeMaven username - the one the preflight just
        // authenticated with. A bare base login is a different request and
        // the gateway is free to refuse it.
        let proxy = nm_proxy_url(&username, &nm_pass, &a.nm.nm_host, a.nm.nm_port)?;
        let (mv, d) = api_relays(
            &dir,
            account.as_deref(),
            a.common.api_proxy.as_deref(),
            Some(&proxy),
        )?;
        api = Some(mv);
        d
    };

    if a.dry_run {
        log::step("Mullvad: dry run, no device is registered");
    } else {
        log::step("Mullvad: registering a dedicated WireGuard device");
    }
    let reg = if a.dry_run {
        // Visibly-fake placeholder, not a generated key: a dry run must not
        // hand out a usable secret in a transcript.
        let kp = Keypair::from_secret([0u8; 32]);
        mullvad::Registration {
            private_key: kp.secret_base64(),
            public_key: kp.public_base64(),
            device: Device {
                id: "dry-run".into(),
                name: Some("dry-run".into()),
                pubkey: Some(kp.public_base64()),
                hijack_dns: None,
                created: Some("now".into()),
                ipv4_address: Some("10.69.122.190/32".into()),
                ipv6_address: Some("fc00:bbbb:bbbb:bb01::6:7abd/128".into()),
            },
        }
    } else {
        let mv = api
            .as_ref()
            .ok_or_else(|| Error::context("no Mullvad API client"))?;
        // The device this Mac's profile is still using must survive an
        // auto-evict; a missing/corrupt state just means nothing to protect.
        let keep = state::load(&dir).ok().and_then(|s| s.wireguard.device_id);
        let opts = RegisterOptions {
            reuse: a.reuse_device.clone(),
            evict: a.evict.clone(),
            confirmed: a.yes,
            auto_evict: !a.no_auto_evict,
            keep,
        };
        mullvad::register_device(mv, &opts)?
    };

    let want_relay =
        a.wg.mullvad_location
            .clone()
            .unwrap_or_else(|| location.split('/').next().unwrap_or(&location).to_string());
    let relay = pick_relay(&relay_data, Some(&want_relay), &mut OsRng)?;
    let geo = relay_data
        .locations
        .get(&relay.location)
        .map(|l| format!("{}/{}", l.country, l.city))
        .unwrap_or_else(|| relay.location.clone());
    log::info(format!(
        "  relay: {} ({}) · {geo}",
        relay.hostname, relay.ipv4_addr_in
    ));

    let ports = parse_ports(a.wg.tcp_ports.as_deref().unwrap_or("443,80,5001"))?;
    for p in &ports {
        if !UDP2TCP_PORTS.contains(p) {
            log::warn(format!(
                "TCP {p} is not one of Mullvad's udp2tcp ports {UDP2TCP_PORTS:?}"
            ));
        }
    }
    let proxy_name =
        a.nm.proxy_name
            .clone()
            .unwrap_or_else(|| format!("NodeMaven-{}", loc.country.to_uppercase()));
    let self_ip = reg
        .device
        .ipv4_address
        .as_deref()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let self_ip_v6 = reg
        .device
        .ipv6_address
        .as_deref()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let conf_path = a
        .conf
        .as_deref()
        .map(|c| state::expand_tilde(c).to_string_lossy().into_owned());

    let mut s = State {
        version: VERSION.to_string(),
        created: now_rfc3339(),
        mullvad_account: account,
        wireguard: state::WireGuardState {
            private_key: reg.private_key,
            public_key: reg.public_key,
            self_ip,
            self_ip_v6,
            dns: a.wg.dns.clone(),
            mtu: a.wg.mtu,
            device_id: Some(reg.device.id.clone()),
            device_name: reg.device.name.clone(),
        },
        relay: state::RelayState {
            hostname: relay.hostname.clone(),
            location: relay.location.clone(),
            ipv4: relay.ipv4_addr_in.clone(),
            ipv6: relay.ipv6_addr_in.clone(),
            public_key: relay.public_key.clone(),
            tcp_port: ports[0],
        },
        bridge: state::BridgeState {
            listen_host: a.wg.listen_host.clone(),
            listen_port: a.wg.listen_port,
            tcp_ports: ports,
            idle_reconnect: a.wg.idle_reconnect,
        },
        nodemaven: state::NodeMavenState {
            base_user: login.value.clone(),
            password: nm_pass,
            username,
            sid,
            location: loc,
            location_label: location,
            host: a.nm.nm_host.clone(),
            port: a.nm.nm_port,
            proxy_name,
            host_ips: Vec::new(),
            options: Some(opts),
            transport,
        },
        process_rule: a.process_rule.clone(),
        conf_path,
        dns_fallback: a.dns_fallback,
        leak_guard: !a.no_leak_guard,
    };
    if a.dry_run {
        // Nothing is saved, installed, probed or written: `--dry-run` used to
        // do all four (field report, 2026-12-23).
        let text = surge::render_full(&params_from_state(&s))?;
        log::step("dry run - nothing was written, installed or probed");
        log::info("  the keys/IPs below are placeholders; drop --dry-run to register");
        log::info("  a real device and write the profile");
        if s.leak_guard {
            log::info("  the [Host] gate pin is resolved by a real setup (dry run stays offline)");
        }
        println!("{text}");
        return Ok(0);
    }

    // Slice 50: pin the proxy gate's A records into [Host] so encrypted DNS
    // can follow the outbound rules (Surge drops to DIRECT when the matched
    // proxy's server is a domain). Persisted; rotate/relay keep the pin.
    if s.leak_guard {
        s.nodemaven.host_ips = pin_gate_host(
            &s.nodemaven.base_user,
            &s.nodemaven.password,
            &s.nodemaven.host,
        );
    }

    state::save(&dir, &s)?;

    if a.install_service {
        // Point the agent at THIS binary, then make sure the shim is really
        // serving. `setup` used to stop at "LaunchAgent installed" and leave a
        // not-loaded job for the user to start by hand.
        let exe = std::env::current_exe()
            .map_err(|e| Error::with_source("locating the current binary", e))?;
        crate::service::point_at(&exe, &dir)?;
        crate::service::ensure(&dir)?;
    } else {
        // Python restarted an already-installed agent here (macOS only).
        crate::service::restart_if_installed(&dir)?;
    }

    // Probe BEFORE the profile is written: Surge auto-reloads a changed
    // profile and the probe shares its static key (Python's ordering).
    let mut verified = true;
    if !a.no_verify {
        log::step("verifying (before the profile is written)");
        verified = verify(&s, a.wg.timeout, a.wg.no_wg_check, true, true, true);
    }
    if let Some(conf) = &s.conf_path {
        let path = PathBuf::from(conf);
        let backup = surge::write_profile(&path, &params_from_state(&s))?;
        match backup {
            Some(b) => log::step(format!(
                "wrote {} (backup: {})",
                path.display(),
                b.file_name().unwrap_or_default().to_string_lossy()
            )),
            None => log::step(format!("wrote {}", path.display())),
        }
    } else {
        log::step("no --conf given; config not written (state saved)");
    }
    if !verified {
        log::warn("the profile was written anyway, but the tunnel did not verify —");
        log::info("    fix the shim/port first, then activate it in Surge.");
    }
    next_steps(&s);
    Ok(0)
}

/// `socks5h://user:pass@host:port`, percent-encoded by `Url` so a password
/// with `@` or `/` in it still produces a valid proxy URL.
fn nm_proxy_url(user: &str, pass: &str, host: &str, port: u16) -> Result<String> {
    let mut url = reqwest::Url::parse(&format!("socks5h://{host}:{port}"))
        .map_err(|e| Error::user(format!("building the API proxy URL: {e}")))?;
    url.set_username(user)
        .map_err(|_| Error::user("the NodeMaven username cannot be used in a URL"))?;
    url.set_password(Some(pass))
        .map_err(|_| Error::user("the NodeMaven password cannot be used in a URL"))?;
    Ok(url.to_string())
}

/// The NodeMaven route this machine already knows: the FULL username from
/// state.json (the one setup authenticated with), else the base login from
/// config.json. None when neither file has usable credentials.
fn nm_proxy_from_dir(dir: &Path) -> Option<String> {
    if let Ok(s) = state::load(dir) {
        let nm = &s.nodemaven;
        if let Ok(url) = nm_proxy_url(&nm.username, &nm.password, &nm.host, nm.port) {
            return Some(url);
        }
    }
    let c = config::load(dir).ok()??;
    nm_proxy_url(
        &c.nm_user?,
        &c.nm_pass?,
        crate::NODEMAVEN_HOST,
        crate::NODEMAVEN_SOCKS_PORT,
    )
    .ok()
}

/// A relay that cannot exist (TEST-NET-1 address, placeholder key), so
/// `--dry-run` renders a complete profile without touching the network.
fn placeholder_relays() -> RelayList {
    let relay = Relay {
        hostname: "no-osl-wg-001".into(),
        location: "no-osl".into(),
        active: true,
        weight: Some(100),
        ipv4_addr_in: "192.0.2.10".into(),
        ipv6_addr_in: None,
        public_key: "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5".into(),
        daita: None,
        stboot: None,
    };
    let mut locations = BTreeMap::new();
    locations.insert(
        "no-osl".to_string(),
        mullvad::Location {
            country: "Norway".into(),
            city: "Oslo".into(),
        },
    );
    RelayList {
        wireguard: WireGuardSection {
            relays: vec![relay],
        },
        locations,
    }
}

fn doctor(a: DoctorArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    if a.network {
        return api_paths(
            &dir,
            a.common.api_proxy.as_deref(),
            a.common.mullvad_account.as_deref(),
        );
    }
    crate::doctor::run(&dir, a.fix, a.purge_state, a.from.as_deref().map(Path::new))
}

/// Print resolvers, the two names that matter, and two literal-IP probes.
/// Returns the api.mullvad.net answer (the deep probe reuses its addresses)
/// and "the NodeMaven gateway resolves": everything else in the chain is
/// downstream of those two answers.
fn print_network_layers() -> (crate::net::health::Resolved, bool) {
    let rs = crate::net::health::resolvers();
    if rs.is_empty() {
        log::info("  resolvers: (none found)");
    } else {
        log::info(format!("  resolvers: {}", rs.join(", ")));
    }
    let api = crate::net::health::resolve("api.mullvad.net", 443);
    log::info(format!("  DNS {}", api.summary()));
    let nm = crate::net::health::resolve(crate::NODEMAVEN_HOST, crate::NODEMAVEN_SOCKS_PORT);
    log::info(format!("  DNS {}", nm.summary()));
    // Literal addresses: no name server involved, so this is the line that
    // says "the internet works, only DNS is broken".
    for (ip, port) in [("1.1.1.1", 443u16), ("9.9.9.9", 443)] {
        match crate::net::health::tcp_ok(ip, port, Duration::from_secs(3)) {
            Ok(ms) => log::info(format!("  TCP {ip}:{port:<4}  ok   {ms:>6} ms")),
            Err(e) => log::warn(format!("  TCP {ip}:{port:<4}  fail {e}")),
        }
    }
    (api, nm.ok())
}

/// The trusted view of api.mullvad.net: what a DoH resolver says, asked
/// through Surge's listener first (while the chain is up it exits via
/// Mullvad — no direct NodeMaven dial), then NodeMaven when credentials
/// exist (socks5h — it resolves remotely, so a poisoned LOCAL resolver
/// cannot lie to it; the bootstrap path), and directly otherwise.
struct TrustedView {
    /// "Surge (Mullvad)", "NodeMaven" or "direct" — where the answer came from.
    via: &'static str,
    addrs: Vec<IpAddr>,
    ttl: Option<u32>,
    /// Why there is no answer, when `addrs` is empty.
    error: Option<String>,
    /// Something worth saying about the route that failed first.
    note: Option<String>,
}

fn doh_pair(
    proxy_url: Option<&str>,
) -> std::result::Result<(crate::net::health::DohAnswer, crate::net::health::DohAnswer), String> {
    use crate::net::health::{doh_query, DohKind, API_HOST, DOH_ENDPOINT};
    let client =
        crate::net::client(proxy_url, Duration::from_secs(20)).map_err(|e| e.to_string())?;
    let a = doh_query(&client, DOH_ENDPOINT, API_HOST, DohKind::A);
    if let Some(e) = &a.error {
        return Err(e.clone());
    }
    let aaaa = doh_query(&client, DOH_ENDPOINT, API_HOST, DohKind::Aaaa);
    Ok((a, aaaa))
}

fn trusted_doh_view(cfg: &config::Config) -> TrustedView {
    let mut note: Option<String> = None;
    // Surge first: a plain HTTP proxy is all DoH needs (reqwest does the
    // CONNECT itself), and while the chain runs this route rides Mullvad.
    if let Some(sproxy) = surge_http_proxy() {
        match doh_pair(Some(&sproxy)) {
            Ok((a, aaaa)) => {
                let mut addrs = a.addrs.clone();
                addrs.extend(aaaa.addrs.clone());
                return TrustedView {
                    via: "Surge (Mullvad)",
                    addrs,
                    ttl: a.ttl.or(aaaa.ttl),
                    error: None,
                    note: None,
                };
            }
            Err(e) => note = Some(format!("through Surge: {e}")),
        }
    }
    if let (Some(base), Some(pass)) = (cfg.nm_user.clone(), cfg.nm_pass.clone()) {
        if let Ok(url) = nm_proxy_url(
            &base,
            &pass,
            crate::NODEMAVEN_HOST,
            crate::NODEMAVEN_SOCKS_PORT,
        ) {
            match doh_pair(Some(&url)) {
                Ok((a, aaaa)) => {
                    let mut addrs = a.addrs.clone();
                    addrs.extend(aaaa.addrs.clone());
                    return TrustedView {
                        via: "NodeMaven",
                        addrs,
                        ttl: a.ttl.or(aaaa.ttl),
                        error: None,
                        note: None,
                    };
                }
                Err(e) => {
                    let m = format!("through NodeMaven: {e}");
                    note = Some(match note {
                        Some(n) => format!("{n}; {m}"),
                        None => m,
                    });
                }
            }
        }
    }
    match doh_pair(None) {
        Ok((a, aaaa)) => {
            let mut addrs = a.addrs.clone();
            addrs.extend(aaaa.addrs.clone());
            TrustedView {
                via: "direct",
                addrs,
                ttl: a.ttl.or(aaaa.ttl),
                error: None,
                note,
            }
        }
        Err(e) => TrustedView {
            via: "direct",
            addrs: Vec::new(),
            ttl: None,
            error: Some(match note {
                Some(n) => format!("{n}; then {e}"),
                None => e,
            }),
            note: None,
        },
    }
}

/// Resolve the proxy gate's A records for the [Host] pin (slice 50). Surge
/// falls back to DIRECT for encrypted DNS whose matched proxy's server is a
/// domain (loop guard), so the pin is what keeps DoH on the residential
/// exit. Routes mirror trusted_doh_view: Surge first (rides Mullvad while
/// the chain is up), then NodeMaven socks5h (bootstrap; resolves remotely,
/// so a poisoned local resolver cannot lie), then direct DoH. Reserved
/// answers are rejected — a hijacked view must not pin a private IP. An
/// empty result means "omit the pin"; the caller's profile still renders.
fn pin_gate_host(nm_user: &str, nm_pass: &str, host: &str) -> Vec<String> {
    use crate::net::health::{doh_query, is_reserved, DohKind, DOH_ENDPOINT};
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    let mut routes: Vec<(&str, Option<String>)> = Vec::new();
    if let Some(p) = surge_http_proxy() {
        routes.push(("Surge (Mullvad)", Some(p)));
    }
    if let Ok(url) = nm_proxy_url(
        nm_user,
        nm_pass,
        crate::NODEMAVEN_HOST,
        crate::NODEMAVEN_SOCKS_PORT,
    ) {
        routes.push(("NodeMaven", Some(url)));
    }
    routes.push(("direct", None));
    let mut note: Option<String> = None;
    for (label, proxy) in routes {
        let client = match crate::net::client(proxy.as_deref(), Duration::from_secs(20)) {
            Ok(c) => c,
            Err(e) => {
                note = Some(format!("{label}: {e}"));
                continue;
            }
        };
        let a = doh_query(&client, DOH_ENDPOINT, host, DohKind::A);
        if let Some(e) = a.error {
            note = Some(format!("{label}: {e}"));
            continue;
        }
        let ips: Vec<String> = a
            .addrs
            .iter()
            .filter(|ip| ip.is_ipv4() && !is_reserved(ip))
            .map(|ip| ip.to_string())
            .collect();
        if !ips.is_empty() {
            log::info(format!(
                "  [Host] pin: {host} = {} (via {label})",
                ips.join(", ")
            ));
            return ips;
        }
        note = Some(format!("{label}: no usable A records"));
    }
    log::warn(format!(
        "could not resolve {host} for the [Host] pin ({}); encrypted DNS may \
         fall back to DIRECT — re-run `surgechain setup` when a route works",
        note.unwrap_or_else(|| "no route".into())
    ));
    Vec::new()
}

/// Deep probe (slice 33): three views that can disagree about
/// api.mullvad.net — the system resolver, a trusted DoH resolver, and an
/// HTTPS probe forced onto each IPv4 candidate (reqwest `.resolve()` keeps
/// the TLS name and the Host header, so only the address changes). The field
/// error of 2026-12-26 (`tcp connect error: Operation timed out (os error
/// 60)`) fits a poisoned answer, an IP block and an SNI filter equally; only
/// these three lines together say which one it is. Writes nothing.
fn deep_probe(cfg: &config::Config, api: &crate::net::health::Resolved) {
    use crate::net::health::{
        forced_ip_probe, is_reserved, verdict, AddrReport, Family, Verdict, API_HOST,
        HTTPS_PROBE_TIMEOUT, TCP_PROBE_TIMEOUT,
    };

    log::step("deep probe: is the answer honest, and does the address open?");
    let trusted = trusted_doh_view(cfg);
    let system: Vec<IpAddr> = api.addrs.clone();

    // The system answer, family by family: a broken IPv6 path looks exactly
    // like a poisoned name until the two are told apart.
    let (v4, v6) = crate::net::health::split_by_family(&system);
    log::info(format!(
        "  system answer: {}{}",
        if v4.is_empty() {
            "no IPv4".to_string()
        } else {
            format!(
                "{} v4 ({})",
                v4.len(),
                v4.iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        if v6.is_empty() {
            " · no AAAA".to_string()
        } else {
            format!(
                " · {} v6 ({})",
                v6.len(),
                v6.iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    ));

    // Slice 39: a public API name can never legitimately resolve to a
    // private/reserved address — say so decisively, before any probe result.
    let reserved: Vec<String> = system
        .iter()
        .filter(|a| is_reserved(a))
        .map(|a| a.to_string())
        .collect();
    if !reserved.is_empty() {
        log::error(format!(
            "  !! {API_HOST} resolves to {} — a private/reserved address; a public API name can never legitimately live there",
            reserved.join(", ")
        ));
        log::error("  this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS), not a block: connecting there blackholes → os error 60");
        log::info(
            "  next: check `grep -i mullvad /etc/hosts` and the router/ISP resolver; the NodeMaven",
        );
        log::info("        route resolves remotely (socks5h), so it bypasses this hijack — `setup` retries through it");
    }

    match (&trusted.error, trusted.addrs.is_empty()) {
        (Some(e), _) => log::warn(format!(
            "  trusted DoH view: unavailable ({e}) — {}",
            if reserved.is_empty() {
                "cannot tell a poisoned answer from a block"
            } else {
                "the reserved answer above is already decisive"
            }
        )),
        (None, false) => {
            let agree = crate::net::health::answers_match(&system, &trusted.addrs);
            let line = format!(
                "  trusted DoH ({}): {} (TTL {}) — {}",
                trusted.via,
                trusted
                    .addrs
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                trusted
                    .ttl
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "?".into()),
                if agree {
                    "same answer as the system".to_string()
                } else {
                    format!(
                        "DIFFERENT from the system answer {}",
                        if system.is_empty() {
                            "(none)".to_string()
                        } else {
                            system
                                .iter()
                                .map(|a| a.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    )
                }
            );
            if agree {
                log::info(line);
            } else {
                log::warn(line);
            }
        }
        (None, true) => log::warn(format!(
            "  trusted DoH ({}): the name has no A/AAAA record there either",
            trusted.via
        )),
    }
    if let Some(n) = &trusted.note {
        log::info(format!("  (earlier trusted route(s) failed: {n})"));
    }

    // Candidates: the system's addresses and any trusted address the system
    // does not have — the one that would work if the system answer is the lie.
    let mut cands: Vec<(IpAddr, bool, bool)> = Vec::new();
    for ip in &system {
        cands.push((*ip, true, trusted.addrs.contains(ip)));
    }
    for ip in &trusted.addrs {
        if !cands.iter().any(|(a, _, _)| a == ip) {
            cands.push((*ip, false, true));
        }
    }

    let mut reports: Vec<AddrReport> = Vec::new();
    for (ip, in_system, in_trusted) in cands {
        let tcp = crate::net::health::tcp_ok(&ip.to_string(), 443, TCP_PROBE_TIMEOUT);
        let https = if ip.is_ipv4() {
            Some(forced_ip_probe(ip, 443, HTTPS_PROBE_TIMEOUT))
        } else {
            None
        };
        let from = match (in_system, in_trusted) {
            (true, true) => "system+DoH",
            (true, false) => "system",
            _ => "DoH only",
        };
        let tcp_s = match &tcp {
            Ok(ms) => format!("ok {ms:>6} ms"),
            Err(e) => format!("fail  {e}"),
        };
        let https_s = match &https {
            Some(h) => h.summary(),
            None => "skipped (IPv6 — the forced probe is IPv4-only)".to_string(),
        };
        if tcp.is_ok() && https.as_ref().is_some_and(|h| h.ok()) {
            log::ok(format!(
                "  {} {ip:<15} {from:<11} TCP {tcp_s}  HTTPS {https_s}",
                Family::of(&ip).label()
            ));
        } else {
            log::warn(format!(
                "  {} {ip:<15} {from:<11} TCP {tcp_s}  HTTPS {https_s}",
                Family::of(&ip).label()
            ));
        }
        reports.push(AddrReport {
            ip,
            in_system,
            in_trusted,
            tcp,
            https,
        });
    }

    let v = verdict(
        &system,
        if trusted.addrs.is_empty() {
            None
        } else {
            Some(&trusted.addrs)
        },
        &reports,
    );
    match v {
        Verdict::Works => {
            log::ok(format!(
                "  verdict: the answer is honest and {} answers directly — DNS and the direct path to {API_HOST} work",
                system.first().map(|a| a.to_string()).unwrap_or_default()
            ));
            log::info("  any remaining failure is not this network: check the account, the credentials and Surge");
        }
        Verdict::PoisonedDns => {
            if !system.is_empty() && system.iter().all(is_reserved) {
                log::error("  verdict: POISONED DNS — the system answer is a private/reserved address (a hijack) and does not work; no trusted view is needed to see that");
            } else {
                log::error("  verdict: POISONED DNS — the system answer does not match the trusted one and does not work");
            }
            log::error("  the name is answered by someone else (poisoning or a stale cache); do not trust it");
            log::info(
                "  next: give the API a path that resolves remotely — `setup` already retries",
            );
            log::info("        through NodeMaven when --nm-user/--nm-pass are given, or pass");
            log::info(
                "        --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'",
            );
        }
        Verdict::IpBlocked => {
            log::error(
                "  verdict: IP BLOCK — the address is the right one, the TCP connect never opens",
            );
            log::error("  this network blackholes api.mullvad.net's IP (IP-list blocking is how Mullvad is filtered)");
            log::info(
                "  next: reach the API through NodeMaven (`setup` retries through it by itself)",
            );
            log::info("        or --api-proxy http://127.0.0.1:6152 via Surge, or change network");
        }
        Verdict::HttpBlocked(s) => {
            log::error(format!(
                "  verdict: BLOCK PAGE — TCP and TLS work, but the API answered HTTP {s}, not a relay list"
            ));
            log::info("  a captive portal or a filtering middlebox is answering in its place");
            log::info("  next: log in to the network's portal, or reach the API through NodeMaven");
        }
        Verdict::Filtered(phase) => {
            let what = match phase {
                crate::net::health::Phase::Tls => {
                    "the TLS handshake dies after the connect — filtering on the name (SNI/DPI) or an intercepting certificate"
                }
                crate::net::health::Phase::Headers => {
                    "TCP and TLS complete, the response never comes — filtered after the handshake"
                }
                crate::net::health::Phase::Body => {
                    "the answer starts and is cut off — filtered mid-response"
                }
                _ => "the request dies after the TCP connect",
            };
            log::error(format!(
                "  verdict: FILTERED AFTER CONNECT — {what} (phase: {})",
                phase.label()
            ));
            log::info("  next: an IP change does not help here; use the NodeMaven route");
            log::info("        (`setup` retries through it by itself) or --api-proxy");
        }
        Verdict::NoDns => {
            log::error("  verdict: api.mullvad.net does not resolve here — no address to probe");
        }
        Verdict::Unknown => {
            log::warn("  verdict: no IPv4 HTTPS result to judge (an AAAA-only answer; the forced probe is IPv4-only)");
        }
    }
}

/// `doctor --network`: try every route to api.mullvad.net and print the whole
/// error of each, in order, with timings. On a filtering network the question
/// is never "reachable?" but *which hop* ate the packet - and only the last
/// cause of a reqwest error says so. Writes nothing.
fn api_paths(dir: &std::path::Path, api_proxy: Option<&str>, account: Option<&str>) -> Result<i32> {
    log::step("doctor --network: every route to api.mullvad.net");
    let cfg = config::load(dir)?.unwrap_or_default();
    log::info(format!(
        "  config: nm-user {}, location {}, isp {}",
        cfg.nm_user.as_deref().unwrap_or("-"),
        cfg.location.as_deref().unwrap_or("-"),
        cfg.isp.as_deref().unwrap_or("-")
    ));
    let (api_resolved, nm_dns) = print_network_layers();
    let api_dns = api_resolved.ok();
    log::info(format!(
        "  Mullvad app: {}",
        if mullvad_app_running() {
            "GUI running (that is not the same as connected - see DNS above)"
        } else if mullvad_daemon_running() {
            "GUI not running (only the background daemon - normal after quitting)"
        } else {
            "not running"
        }
    ));

    let mut routes: Vec<(String, Option<String>)> = vec![("direct".into(), None)];
    // While the chain is up, Surge's listener exits via Mullvad: probe it,
    // and NodeMaven BEHIND it (the CONNECT forwarder) — the route the data
    // plane actually uses. The forwarder must outlive the probe loop.
    let surge_fwd = surge_listener().and_then(|up| {
        crate::net::ConnectForwarder::spawn(
            up,
            &format!("{}:{}", crate::NODEMAVEN_HOST, crate::NODEMAVEN_SOCKS_PORT),
        )
        .ok()
    });
    if let Some(sp) = surge_http_proxy() {
        routes.push(("Surge 6152 (via Mullvad)".into(), Some(sp)));
    }
    if let (Some(base), Some(pass)) = (cfg.nm_user.clone(), cfg.nm_pass.clone()) {
        let host = crate::NODEMAVEN_HOST;
        let port = crate::NODEMAVEN_SOCKS_PORT;
        if let Some(fwd) = &surge_fwd {
            if let Ok(url) = nm_proxy_url(&base, &pass, "127.0.0.1", fwd.port()) {
                routes.push(("NodeMaven via Mullvad".into(), Some(url)));
            }
        }
        if let Ok(url) = nm_proxy_url(&base, &pass, host, port) {
            routes.push(("NodeMaven direct (bootstrap)".into(), Some(url)));
        }
        if let Some(location) = cfg.location.clone() {
            if let Ok(loc) = nodemaven::parse_location(&location) {
                let opts = UsernameOptions {
                    sid: Some(nodemaven::new_sid()),
                    isp: cfg.isp.clone(),
                    zip: None,
                    filter: "medium".into(),
                    speed_fast: false,
                    mobile: false,
                    ipv4_only: false,
                    ttl: None,
                    norotate: false,
                    rotating: false,
                };
                if let Ok(full) = nodemaven::build_username(&base, &loc, &opts) {
                    if let Ok(url) = nm_proxy_url(&full, &pass, host, port) {
                        routes.push(("NodeMaven direct, targeted".into(), Some(url)));
                    }
                }
            }
        }
    }
    if let Some(p) = api_proxy {
        routes.push(("--api-proxy".into(), Some(p.to_string())));
    }

    let mut working: Vec<String> = Vec::new();
    for (label, proxy) in &routes {
        let started = std::time::Instant::now();
        // Cheap header-only probe (Range: bytes=0-0), not the 753 KB relay
        // download: each route times out in seconds, not the 90 s body read.
        let res = Mullvad::new(account, proxy.as_deref(), Duration::from_secs(12))
            .and_then(|mv| mv.probe_api());
        let ms = started.elapsed().as_millis();
        match res {
            Ok(p) if (200..300).contains(&p.status) => {
                let range = if p.range_honored {
                    "Range honored"
                } else {
                    "Range ignored"
                };
                log::ok(format!(
                    "  {label:26} ok   {ms:6} ms, HTTP {} ({range}, {} B)",
                    p.status, p.body_bytes
                ));
                working.push(label.clone());
            }
            Ok(p) => log::warn(format!(
                "  {label:26} fail {ms:6} ms, HTTP {} (reachable, but not a relay list — block page?)",
                p.status
            )),
            Err(e) => log::warn(format!("  {label:26} fail {ms:6} ms, {e}")),
        }
    }

    log::info("");
    if api_dns {
        deep_probe(&cfg, &api_resolved);
        log::info("");
    }
    if !api_dns && !nm_dns {
        log::error("  verdict: this Mac has no working DNS - no route can succeed, and the");
        log::error("  API is not the problem. Wait until a name resolves (Mullvad app:");
        log::error("  'Connected'), then: curl -sS -m 10 https://am.i.mullvad.net/json");
        return Ok(2);
    }
    if !api_dns {
        log::warn("  api.mullvad.net does not resolve here (DNS filtering) - only a proxy route can reach it");
    }
    if working.iter().any(|l| l == "direct") {
        log::ok(
            "  verdict: the API answers directly - quit the Mullvad app and run `surgechain setup`",
        );
        return Ok(0);
    }
    if let Some(label) = working.first() {
        log::ok(format!(
            "  verdict: the API answers through '{label}' - give setup that URL with --api-proxy"
        ));
        return Ok(0);
    }
    log::error("  verdict: no route to api.mullvad.net from this machine");
    api_path_hint();
    Ok(2)
}

fn next_steps(s: &State) {
    let nm = &s.nodemaven;
    log::info("");
    log::info("─".repeat(72));
    log::info(format!(
        "  Mullvad exit : {} → {}",
        s.relay.hostname, s.wireguard.self_ip
    ));
    log::info(format!(
        "  Transport    : UDP-over-TCP, relay TCP {}",
        s.relay.tcp_port
    ));
    log::info(format!(
        "  Shim         : udp://{}:{}",
        s.bridge.listen_host, s.bridge.listen_port
    ));
    log::info(format!(
        "  Residential  : {} → policy {}",
        nm.location_label, nm.proxy_name
    ));
    log::info("─".repeat(72));
    log::info("  1. shim running?   surgechain service status");
    log::info("  2. Surge → Profile → reload the profile, then set it active");
    log::info("  3. Surge → Dashboard: 'Mullvad' should show a live WireGuard handshake");
    log::info(format!(
        "  4. open Chrome → https://ipinfo.io  (expect {})",
        nm.location_label
    ));
    log::info("");
    log::info("  new residential IP :  surgechain rotate");
    log::info("  new Mullvad relay  :  surgechain relay --mullvad-location 'Sweden/Gothenburg'");
    log::info("  full check         :  surgechain verify");
}

fn rotate(a: RotateArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    let mut s = state::load(&dir)?;
    // A full --proxy on rotate replaces the template; otherwise the persisted
    // template (slice 57) is kept and ONLY the sid swaps — the sticky
    // norotate/zip/speed targeting the user pasted survives a rotation. Old
    // state without a template falls back to this invocation's flags.
    let parsed = match a.nm.proxy.as_deref() {
        Some(p) => Some(nodemaven::parse_proxy_string(p)?),
        None => None,
    };
    let (base, pwd, loc, transport, template) = match &parsed {
        Some(pp) => (
            pp.base.clone(),
            pp.password.clone(),
            pp.location.clone(),
            pp.transport,
            Some(pp.options.clone()),
        ),
        None => (
            a.nm.nm_user
                .clone()
                .unwrap_or_else(|| s.nodemaven.base_user.clone()),
            a.nm.nm_pass
                .clone()
                .unwrap_or_else(|| s.nodemaven.password.clone()),
            s.nodemaven.location.clone(),
            s.nodemaven.transport,
            s.nodemaven.options.clone(),
        ),
    };
    let sid =
        a.nm.sid
            .clone()
            .or_else(|| parsed.as_ref().and_then(|p| p.options.sid.clone()))
            .unwrap_or_else(nodemaven::new_sid);
    let opts = match template {
        Some(t) => {
            let mut o = t;
            o.sid = Some(sid.clone());
            if a.nm.isp.is_some() {
                o.isp = a.nm.isp.clone();
            }
            if a.nm.zip.is_some() {
                o.zip = a.nm.zip.clone();
            }
            if a.nm.ttl.is_some() {
                o.ttl = a.nm.ttl;
            }
            if a.nm.filter != "medium" {
                o.filter = a.nm.filter.clone();
            }
            o.speed_fast |= a.nm.speed_fast;
            o.mobile |= a.nm.mobile;
            o.ipv4_only |= a.nm.ipv4_only;
            o.norotate |= a.nm.norotate;
            o.rotating |= a.nm.rotating;
            o
        }
        None => nm_opts(&a.nm, sid.clone()),
    };
    let username = nodemaven::build_username(&base, &loc, &opts)?;
    s.nodemaven.username = username;
    s.nodemaven.sid = sid.clone();
    s.nodemaven.base_user = base;
    s.nodemaven.password = pwd;
    s.nodemaven.location = loc.clone();
    s.nodemaven.location_label = loc.raw.clone();
    s.nodemaven.options = Some(opts);
    s.nodemaven.transport = transport;
    if let Some(pp) = &parsed {
        s.nodemaven.host = pp.host.clone();
        s.nodemaven.port = pp.port;
    }
    log::info(format!("new session {sid}"));
    log::info(format!("username: {}", s.nodemaven.username));
    commit_conf_then_state(&dir, &s)?;
    if s.conf_path.is_some() {
        log::info("reload the profile in Surge");
    }
    if !a.nm.no_proxy_check {
        let nm = &s.nodemaven;
        let res = nm_check_routed(
            &nm.username,
            &nm.password,
            &nm.host,
            nm.port,
            Duration::from_secs(25),
            nm.transport,
        );
        if res.ok {
            log::ok(format!(
                "exit IP {} — {}",
                res.ip.unwrap_or_default(),
                res.detail.unwrap_or_default()
            ));
        } else {
            log::error(res.detail.unwrap_or_default());
        }
    }
    Ok(0)
}

fn relay(a: RelayArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    let mut s = state::load(&dir)?;
    // Same routes as setup (direct → Surge → NodeMaven from state), with the
    // cached list as the offline fallback: switching relay must not need a
    // reachable API when the cache already knows the relays.
    let nm_proxy = nm_proxy_url(
        &s.nodemaven.username,
        &s.nodemaven.password,
        &s.nodemaven.host,
        s.nodemaven.port,
    )
    .ok();
    // Same outer cache catch as locations: api_relays honors an explicit
    // --api-proxy alone, but switching relay may still answer from the
    // cache when that proxy is down (rotation needs no live API).
    let data = match api_relays(
        &dir,
        s.mullvad_account.as_deref(),
        a.common.api_proxy.as_deref(),
        nm_proxy.as_deref(),
    ) {
        Ok((_mv, d)) => d,
        Err(e) => match crate::relay::load_cache(&dir) {
            Some((d, age)) => {
                log::warn(format!(
                    "  every API route failed; using the cached relay list ({age})"
                ));
                d
            }
            None => return Err(e),
        },
    };
    let want =
        a.wg.mullvad_location
            .clone()
            .unwrap_or_else(|| s.relay.location.clone());
    // Rotation: land on ANOTHER server than the one in use (same location
    // by default; --mullvad-location changes it). An explicit hostname
    // request still wins inside pick_relay_avoiding.
    let r = pick_relay_avoiding(&data, Some(&want), &mut OsRng, Some(&s.relay.hostname))?;
    s.relay.hostname = r.hostname.clone();
    s.relay.location = r.location.clone();
    s.relay.ipv4 = r.ipv4_addr_in.clone();
    s.relay.ipv6 = r.ipv6_addr_in.clone();
    s.relay.public_key = r.public_key.clone();
    // A4 fixed: without --tcp-ports the configured ports are kept. Python's
    // argparse default silently reset them on every `relay` invocation.
    if let Some(spec) = &a.wg.tcp_ports {
        let ports = parse_ports(spec)?;
        s.bridge.tcp_ports = ports.clone();
        s.relay.tcp_port = ports[0];
    }
    log::info(format!(
        "relay → {} ({}) tcp {}",
        r.hostname, r.ipv4_addr_in, s.relay.tcp_port
    ));
    commit_conf_then_state(&dir, &s)?;
    // The shim must reconnect to the NEW relay: restart an installed agent.
    // When none was ever installed, install one instead of a silent no-op
    // (field report 2026-12-24: `service install` had to be run by hand).
    let installed = crate::service::plist_path()
        .map(|p| p.exists())
        .unwrap_or(false);
    if installed {
        crate::service::restart_if_installed(&dir)?;
    } else {
        crate::service::ensure(&dir)?;
    }
    if !a.wg.no_wg_check {
        std::thread::sleep(Duration::from_secs(1));
        verify(&s, a.wg.timeout, false, true, true, true);
    }
    Ok(0)
}

fn verify_cmd(a: VerifyArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    let s = state::load(&dir)?;
    // A shim that is not installed, not loaded or not bound is the most common
    // reason [1/4] fails. Bring it up here instead of printing a hint the user
    // has to turn into a second command.
    crate::service::ensure(&dir)?;
    // Talking to a shim built from older code is the single most confusing
    // failure: say so before the probe, not after it fails.
    crate::deploy::stale_warning();
    if a.tcp_only {
        return Ok(if tcp_liveness(&s, a.wg.timeout) { 0 } else { 2 });
    }
    Ok(
        if verify(
            &s,
            a.wg.timeout,
            a.wg.no_wg_check,
            a.no_proxy_check,
            a.no_udp_check,
            false,
        ) {
            0
        } else {
            2
        },
    )
}

/// `setup` failing on the Mullvad API is not fatal when a state already
/// exists: the CLI can prove the user does not need setup again.
fn setup_network_hint(dir: &Path, e: &Error) {
    if !e.is_network() {
        return;
    }
    let Ok(s) = state::load(dir) else {
        return;
    };
    log::info("");
    log::info("  you do not need setup again on this Mac: state.json already holds");
    log::info(format!(
        "  device '{}' ({}) on relay {} ({}).",
        s.wireguard
            .device_name
            .clone()
            .unwrap_or_else(|| "?".into()),
        s.wireguard.self_ip,
        s.relay.hostname,
        s.relay.ipv4
    ));
    log::info("  the API is only needed to register a device, switch relay, or list/evict");
    log::info("  day to day:   surgechain service status · surgechain verify");
}

fn devices(a: DevicesArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    let account = account_or_ask(&a.common)?;
    let mv = api_client(&dir, Some(&account), a.common.api_proxy.as_deref())?;
    let devices = mv.devices()?;
    let me = mv.me()?;
    log::info(format!(
        "{}/{} device slots used",
        devices.len(),
        me.device_limit()
    ));
    let mut sorted: Vec<&Device> = devices.iter().collect();
    sorted.sort_by(|x, y| x.created.cmp(&y.created));
    for d in sorted {
        log::info(format!("  {}", d.display_line()));
    }
    // Python printed "newest (the one that gets evicted)" here; nothing is
    // ever evicted implicitly now (A7/A8), so the hint is gone.
    Ok(0)
}

fn evict(a: EvictArgs) -> Result<i32> {
    let target = match (&a.device_id, &a.name) {
        (Some(id), None) => id.clone(),
        (None, Some(name)) => name.clone(),
        (Some(_), Some(_)) => return Err(Error::user("give --device-id or --name, not both")),
        (None, None) => {
            return Err(Error::user(
                "evict needs an explicit --device-id or --name; there is no \
                 implicit 'newest' target",
            ))
        }
    };
    let dir = state::expand_tilde(&a.common.state_dir);
    let account = account_or_ask(&a.common)?;
    let mv = api_client(&dir, Some(&account), a.common.api_proxy.as_deref())?;
    let devices = mv.devices()?;
    if devices.is_empty() {
        log::info("no devices");
        return Ok(0);
    }
    let dev = mullvad::evict(&mv, &devices, &target, a.yes)?;
    log::info(format!("deleted {} ({})", dev.name_or_unknown(), dev.id));
    Ok(0)
}

fn locations(a: LocationsArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    // Same routes as setup/relay (direct → Surge 6152 → NodeMaven) with the
    // cached list as the offline fallback. The outer cache catch also covers
    // an explicit --api-proxy that is down: api_relays honors that route
    // alone, but listing locations may still answer from the cache.
    let nm_proxy = nm_proxy_from_dir(&dir);
    let data = match api_relays(
        &dir,
        None,
        a.common.api_proxy.as_deref(),
        nm_proxy.as_deref(),
    ) {
        Ok((_mv, d)) => d,
        Err(e) => match crate::relay::load_cache(&dir) {
            Some((d, age)) => {
                log::warn(format!(
                    "  every API route failed; using the cached relay list ({age})"
                ));
                d
            }
            None => return Err(e),
        },
    };
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for r in &data.wireguard.relays {
        if r.active {
            *counts.entry(r.location.as_str()).or_insert(0) += 1;
        }
    }
    log::info("Mullvad WireGuard locations (use with --mullvad-location):");
    for (code, n) in &counts {
        if let Some(l) = data.locations.get(*code) {
            log::info(format!(
                "  {code:10} {}/{:<22} {n} relays",
                l.country, l.city
            ));
        }
    }
    log::info("");
    log::info(
        "NodeMaven targeting: --location 'Country' or 'Country/City' \
         (or 'Country/Region/City'); ~190 countries, ISO-2 codes.",
    );
    Ok(0)
}

fn show(a: ShowArgs) -> Result<i32> {
    let s = state::load(&state::expand_tilde(&a.state_dir))?;
    if a.conf_only {
        print!("{}", surge::render_full(&params_from_state(&s))?);
    } else {
        let shown = if a.secrets { s } else { s.redacted_clone() };
        println!("{}", state::to_json(&shown)?);
    }
    Ok(0)
}

fn bridge(a: BridgeArgs) -> Result<i32> {
    let s = state::load(&state::expand_tilde(&a.state_dir))?;
    let ports = if s.bridge.tcp_ports.is_empty() {
        vec![s.relay.tcp_port]
    } else {
        s.bridge.tcp_ports.clone()
    };
    let listen = socket_addr(&s.bridge.listen_host, s.bridge.listen_port)?;
    let relay: IpAddr = s
        .relay
        .ipv4
        .parse()
        .map_err(|_| Error::user(format!("relay ipv4 '{}' does not parse", s.relay.ipv4)))?;
    let mut cfg = tun::Config::new(listen, relay, ports)?;
    cfg.idle_reconnect = Duration::from_secs_f64(s.bridge.idle_reconnect.max(0.0));
    cfg.verbose = !a.quiet;
    let handle = match tun::start(cfg) {
        Ok(h) => h,
        Err(e) => {
            // "Address already in use" with no owner named is the second most
            // confusing failure after the stale binary: usually a `bridge`
            // left running from a previous run, holding the agent's port.
            if let Some(who) = crate::service::shim_listening(listen.port()) {
                return Err(Error::user(format!(
                    "udp/{} is already bound ({who}); another shim is running. \
                     `surgechain service status` shows the agent, `surgechain doctor --fix` \
                     stops a stale one.",
                    listen.port()
                )));
            }
            return Err(e);
        }
    };
    if !a.quiet {
        log::info(format!(
            "udp2tcp shim on udp://{} — Ctrl-C to stop",
            handle.local_addr()
        ));
    }
    // `wait()` stops the shim; `serve()` keeps it running. Using `wait()`
    // here made `bridge` exit 0 immediately, which is exactly the
    // "job state = exited" loop the user saw while nothing listened.
    handle.serve()?;
    Ok(0)
}

// ── config ──────────────────────────────────────────────────────────────────

/// Fill the setup flags from the saved config, one flag at a time. Command
/// line and environment always win; a boolean can only be turned on.
fn apply_config(a: &mut SetupArgs, c: config::Config) {
    a.common.mullvad_account = a.common.mullvad_account.take().or(c.mullvad_account);
    a.nm.nm_user = a.nm.nm_user.take().or(c.nm_user);
    a.nm.nm_pass = a.nm.nm_pass.take().or(c.nm_pass);
    a.nm.isp = a.nm.isp.take().or(c.isp);
    a.nm.proxy_name = a.nm.proxy_name.take().or(c.proxy_name);
    a.location = a
        .location
        .take()
        .filter(|s| !s.trim().is_empty())
        .or(c.location);
    a.wg.mullvad_location = a.wg.mullvad_location.take().or(c.mullvad_location);
    a.wg.tcp_ports = a.wg.tcp_ports.take().or(c.tcp_ports);
    a.conf = a.conf.take().or(c.conf);
    a.install_service = a.install_service || c.install_service.unwrap_or(false);
    a.dns_fallback = a.dns_fallback || c.dns_fallback.unwrap_or(false);
    // Leak guard is default-ON: a remembered opt-out propagates to a bare
    // setup; the CLI flag can only turn it off (there is no --leak-guard).
    a.no_leak_guard = a.no_leak_guard || !c.leak_guard.unwrap_or(true);
}

/// `(label, value)` pairs for the printed summary. The caller passes an
/// already-masked `Config` when the password must not be shown.
fn describe(c: &config::Config) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    let mut push = |k: &'static str, o: &Option<String>| {
        if let Some(s) = o {
            v.push((k, s.clone()));
        }
    };
    push("mullvad-account", &c.mullvad_account);
    push("nm-user", &c.nm_user);
    push("nm-pass", &c.nm_pass);
    push("location", &c.location);
    push("isp", &c.isp);
    push("mullvad-location", &c.mullvad_location);
    push("conf", &c.conf);
    push("tcp-ports", &c.tcp_ports);
    push("proxy-name", &c.proxy_name);
    if let Some(b) = c.install_service {
        v.push(("install-service", b.to_string()));
    }
    if let Some(b) = c.dns_fallback {
        v.push(("dns-fallback", b.to_string()));
    }
    if let Some(b) = c.leak_guard {
        v.push(("leak-guard", b.to_string()));
    }
    v
}

/// One cheap reachability probe on a route (Range: bytes=0-0, 12 s budget,
/// like doctor --network): 2xx means the API answers there. A block page
/// (non-2xx) or a transport failure is Err, so the next route is tried.
fn probe_route(account: Option<&str>, proxy: Option<&str>) -> Result<()> {
    let p = Mullvad::new(account, proxy, Duration::from_secs(12))?.probe_api()?;
    if (200..300).contains(&p.status) {
        Ok(())
    } else {
        Err(Error::user(format!(
            "HTTP {} — reachable, but not the API (block page?)",
            p.status
        )))
    }
}

/// A client for the SMALL API calls (`devices`, `evict`): the first route
/// whose cheap probe answers — direct → Surge's HTTP listener (via Mullvad
/// while the chain is up) → NodeMaven directly (saved credentials; the
/// bootstrap path, labeled). An explicit --api-proxy is honored alone,
/// exactly like api_relays. Field report 2026-12-28: `devices` dialed direct
/// only and died on a filtered network although setup had a working route.
fn api_client(dir: &Path, account: Option<&str>, api_proxy: Option<&str>) -> Result<Mullvad> {
    if api_proxy.is_some() {
        return Mullvad::with_defaults(account, api_proxy);
    }
    // Validates the account (digits only) before any route is tried.
    let direct = Mullvad::with_defaults(account, None)?;
    let direct_err = match probe_route(account, None) {
        Ok(()) => return Ok(direct),
        Err(e) => e,
    };
    log::warn(format!(
        "  api.mullvad.net is unreachable directly: {direct_err}"
    ));
    let mut last_err = direct_err;
    let mut surge_listened = false;
    if let Some(sproxy) = surge_http_proxy() {
        surge_listened = true;
        log::info(format!(
            "  Surge's HTTP proxy answers on {sproxy} - trying it (exits via Mullvad)"
        ));
        match probe_route(account, Some(&sproxy)) {
            Ok(()) => {
                log::ok("  api.mullvad.net reachable through Surge's proxy");
                return Mullvad::with_defaults(account, Some(&sproxy));
            }
            Err(e) => last_err = e,
        }
    }
    if let Some(proxy) = nm_proxy_from_dir(dir) {
        log::info(if surge_listened {
            "  Surge's listener answered but its tunnel route failed (is the profile \
             active and the Mullvad handshake up?) - retrying the API through NodeMaven \
             directly (the credentials setup saved)"
        } else {
            "  retrying the API through NodeMaven directly (bootstrap path: \
             no usable Surge listener; the credentials setup saved)"
        });
        match probe_route(account, Some(&proxy)) {
            Ok(()) => {
                log::ok("  api.mullvad.net reachable through NodeMaven");
                return Mullvad::with_defaults(account, Some(&proxy));
            }
            Err(e) => last_err = e,
        }
    }
    api_path_hint();
    Err(Error::with_source(
        "the Mullvad API is unreachable on every route (direct, Surge 6152, \
         NodeMaven); `surgechain doctor --network` shows each one",
        last_err,
    ))
}

/// Relay list + the API client that fetched it, through the first route that
/// answers: direct → Surge's HTTP listener (exits via Mullvad while the chain
/// is up) → NodeMaven directly (the bootstrap path: the first setup has no
/// tunnel yet). The raw response is cached in the state dir on success; when
/// every route fails, the cache (relays change rarely) keeps setup/relay
/// usable. The returned client is the one device registration should use.
fn api_relays(
    dir: &Path,
    account: Option<&str>,
    api_proxy: Option<&str>,
    nm_proxy: Option<&str>,
) -> Result<(Mullvad, RelayList)> {
    let mv = Mullvad::with_defaults(account, api_proxy)?;
    let direct_err = match mv.relays_raw() {
        Ok(raw) => {
            let d = mullvad::parse_relay_list(&raw)?;
            save_relay_cache(dir, &raw);
            return Ok((mv, d));
        }
        Err(e) => e,
    };
    if !direct_err.is_network() || api_proxy.is_some() {
        return Err(direct_err);
    }
    // Hostile network: every direct API call fails, and the chain cannot be
    // built without relays.
    log::warn(format!(
        "  api.mullvad.net is unreachable directly: {direct_err}"
    ));
    let mut last_err = direct_err;
    // Surge first while the chain is up: its listener (127.0.0.1:6152) exits
    // through Mullvad, so the API never needs a direct NodeMaven dial.
    let sproxy = surge_http_proxy();
    if let Some(sp) = &sproxy {
        log::info(format!(
            "  Surge's HTTP proxy answers on {sp} - trying it (exits via Mullvad)"
        ));
        let mv2 = Mullvad::new(account, Some(sp), Duration::from_secs(20))?;
        match mv2.relays_raw() {
            Ok(raw) => {
                log::ok("  api.mullvad.net reachable through Surge's proxy");
                let d = mullvad::parse_relay_list(&raw)?;
                save_relay_cache(dir, &raw);
                return Ok((mv2, d));
            }
            Err(e) => last_err = e,
        }
    }
    // NodeMaven directly is the one path this tool already trusts — it sees
    // the hostname, not the TLS contents. When Surge's listener answered but
    // its tunnel route failed, say so instead of claiming "no listener"
    // (field report 2026-12-30: `devices` printed both contradictory lines).
    if let Some(proxy) = nm_proxy {
        log::info(if sproxy.is_some() {
            "  Surge's listener answered but its tunnel route failed (is the profile \
             active and the Mullvad handshake up?) - retrying the API through NodeMaven \
             directly (it sees the hostname, not the TLS contents)"
        } else {
            "  retrying the API through NodeMaven directly (bootstrap path: \
             no usable Surge listener; it sees the hostname, not the TLS contents)"
        });
        let mv3 = Mullvad::with_defaults(account, Some(proxy))?;
        match mv3.relays_raw() {
            Ok(raw) => {
                log::ok("  api.mullvad.net reachable through NodeMaven");
                let d = mullvad::parse_relay_list(&raw)?;
                save_relay_cache(dir, &raw);
                return Ok((mv3, d));
            }
            Err(e) => last_err = e,
        }
    }
    relay_cache_or_err(
        dir,
        account,
        sproxy.as_deref().or(nm_proxy),
        Error::with_source(
            "the Mullvad API is unreachable on every route tried (direct, \
             Surge 6152, NodeMaven; the NodeMaven pair is checked before this \
             point, so a wrong password would have stopped setup already). \
             `surgechain doctor --network` shows every route",
            last_err,
        ),
    )
}

/// Last resort when every API route failed: the cached relay list. The
/// registration client prefers the route most likely to pass small requests
/// (Surge while the chain is up, else NodeMaven) over the filtered direct
/// one — the 750 KB list timing out does not mean a 1 KB auth POST will.
fn relay_cache_or_err(
    dir: &Path,
    account: Option<&str>,
    proxy: Option<&str>,
    err: Error,
) -> Result<(Mullvad, RelayList)> {
    if let Some((d, age)) = crate::relay::load_cache(dir) {
        log::warn(format!(
            "  every API route failed; using the cached relay list ({age})"
        ));
        log::info(
            "  relays change rarely; if the chosen one is dead, rerun \
             `surgechain relay` when the API answers",
        );
        let mv = Mullvad::with_defaults(account, proxy)?;
        return Ok((mv, d));
    }
    api_path_hint();
    Err(err)
}

fn save_relay_cache(dir: &Path, raw: &str) {
    if let Err(e) = crate::relay::save_cache(dir, raw) {
        log::warn(format!("  could not cache the relay list: {e}"));
    }
}

/// The one escape hatch this network has left: the Mullvad app the user
/// already runs reaches `api.mullvad.net` through its own tunnel, and the API
/// is only needed once, during `setup`.
fn api_path_hint() {
    log::info("");
    if mullvad_app_running() {
        log::info("  the Mullvad app is running but api.mullvad.net does not answer through");
        log::info("  it: it is either not connected yet, or this network blocks its default");
        log::info("  protocol too. Connect it (WireGuard-over-TCP / obfuscation, whichever");
        log::info("  works there) and confirm with `curl -sS -m 8 https://am.i.mullvad.net/json`.");
    } else if mullvad_daemon_running() {
        log::info("  the Mullvad app itself is NOT running - only its background daemon");
        log::info("  is (it survives quitting the app and does not mean a tunnel is up).");
        log::info("  Start the app and connect it:");
    } else {
        log::info("  no API path from this network. The Mullvad app already on this Mac");
        log::info("  reaches api.mullvad.net through its own tunnel:");
    }
    log::info("    1. start the Mullvad app and connect it");
    log::info("    2. rerun setup with --no-wg-check (its tunnel is in the probe's way)");
    log::info("    3. quit the app before you activate the profile in Surge");
    log::info("  or hand the API a proxy: --api-proxy http://127.0.0.1:6152 (Surge)");
    log::info("  (the API is only needed for a NEW device, `relay`, `devices`/`evict`;");
    log::info("   with a state.json already on disk, `surgechain verify` needs none of it)");
}

/// Surge Mac's HTTP listener (127.0.0.1:6152 by default) if it answers.
/// While the chain runs, that listener is already inside it: traffic sent
/// here exits via Mullvad (the profile's FINAL rule).
fn surge_listener() -> Option<SocketAddr> {
    const ADDR: &str = "127.0.0.1:6152";
    let sa: SocketAddr = ADDR.parse().ok()?;
    std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(300))
        .ok()
        .map(|_| sa)
}

/// The same listener as an HTTP proxy URL for reqwest.
fn surge_http_proxy() -> Option<String> {
    surge_listener().map(|sa| format!("http://{sa}"))
}

/// NodeMaven check that never dials the gateway directly while the chain is
/// up (user demand 2026-12-28: "we should never directly connect to
/// nodemaven, only through Mullvad"). When Surge's listener answers, the
/// SOCKS5 conversation rides a local CONNECT forwarder through it — Surge
/// sends it out via Mullvad, exactly like the data plane. A definitive
/// gateway answer (Ok/Auth) is final. A transport failure through the
/// tunnel, or no listener at all, falls back to the DIRECT dial, labeled:
/// the bootstrap path (the first setup has no tunnel yet — the paradox has
/// no other solution).
fn nm_check_routed(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    transport: nodemaven::Transport,
) -> nodemaven::CheckResult {
    nm_check_routed_with_target_transport(
        username,
        password,
        host,
        port,
        timeout,
        "https://ipinfo.io/json",
        transport,
    )
}

/// Same against an arbitrary URL (the integration tests point this at a fake
/// SOCKS5 server behind a fake Surge CONNECT listener, plain-HTTP target).
/// SOCKS5 transport; [`nm_check_routed_with_target_transport`] for HTTP.
pub fn nm_check_routed_with_target(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    url: &str,
) -> nodemaven::CheckResult {
    nm_check_routed_with_target_transport(
        username,
        password,
        host,
        port,
        timeout,
        url,
        nodemaven::Transport::Socks5,
    )
}

/// Transport-aware routed check. The CONNECT forwarder is a transparent TCP
/// tunnel, so the local probe speaks whichever proxy protocol the gate port
/// speaks (socks5h or http) through it — Surge sends the bytes out via Mullvad.
pub fn nm_check_routed_with_target_transport(
    username: &str,
    password: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    url: &str,
    transport: nodemaven::Transport,
) -> nodemaven::CheckResult {
    let listener = surge_listener();
    let had_listener = listener.is_some();
    if let Some(upstream) = listener {
        match crate::net::ConnectForwarder::spawn(upstream, &format!("{host}:{port}")) {
            Ok(fwd) => {
                log::info(format!(
                    "  route: NodeMaven through Surge ({upstream}) → Mullvad"
                ));
                let res = nodemaven::check_with_target_transport(
                    username,
                    password,
                    "127.0.0.1",
                    fwd.port(),
                    timeout,
                    url,
                    transport,
                );
                match res.kind {
                    nodemaven::CheckKind::Ok | nodemaven::CheckKind::Auth => return res,
                    _ => log::warn(format!(
                        "  through the tunnel: {} — retrying directly (bootstrap path)",
                        res.detail.clone().unwrap_or_default()
                    )),
                }
            }
            Err(e) => log::warn(format!(
                "  cannot start the CONNECT forwarder through Surge: {e}"
            )),
        }
    }
    log::info(if had_listener {
        "  route: direct to NodeMaven (Surge's listener answered but its tunnel route \
         failed — bootstrap dial; is the profile active and the handshake up?)"
    } else {
        "  route: direct to NodeMaven (bootstrap path — no usable Surge listener)"
    });
    nodemaven::check_with_target_transport(username, password, host, port, timeout, url, transport)
}

/// Slice 51: the UDP-relay probe never dials the gateway directly while the
/// chain is up — the TCP control connection rides the same CONNECT forwarder
/// as nm_check_routed (Surge → Mullvad → gate). The UDP datagrams to the
/// returned BND address ride the VIF (FINAL,Mullvad) when Enhanced Mode is
/// ON, so both halves share the Mullvad exit and a source-IP association
/// check at the gateway holds. A definitive gateway answer (Ok/Refused/Auth)
/// is final; a transport failure falls back to the labeled bootstrap dial,
/// which prefers the pinned [Host] IPs over the local resolver. A 0.0.0.0
/// BND reply ("same host as the TCP connection") is re-pinned to the [Host]
/// IPs: through the forwarder the TCP peer is 127.0.0.1, not the gateway.
fn udp_check_routed(nm: &state::NodeMavenState, timeout: Duration) -> crate::net::udp::UdpResult {
    use crate::net::udp::{self, UdpKind};
    // UDP ASSOCIATE is SOCKS5-only. In HTTP mode the gate's SOCKS5 port (1080)
    // is the UDP sibling — same credentials, same sticky exit (slice 58).
    let udp_port = if nm.transport == nodemaven::Transport::Http {
        crate::NODEMAVEN_SOCKS_PORT
    } else {
        nm.port
    };
    let sibling_note = if nm.transport == nodemaven::Transport::Http {
        " (HTTP mode: UDP rides the SOCKS5 sibling :1080, same exit)"
    } else {
        ""
    };
    let listener = surge_listener();
    let had_listener = listener.is_some();
    if let Some(upstream) = listener {
        match crate::net::ConnectForwarder::spawn(upstream, &format!("{}:{}", nm.host, udp_port)) {
            Ok(fwd) => {
                log::info(format!(
                    "  route: UDP ASSOCIATE through Surge ({upstream}) → Mullvad; datagrams \
                     ride the VIF in Enhanced Mode{sibling_note}"
                ));
                let res = udp::check(
                    &nm.username,
                    &nm.password,
                    "127.0.0.1",
                    fwd.port(),
                    &[],
                    &nm.host_ips,
                    timeout,
                );
                match res.kind {
                    UdpKind::Ok | UdpKind::Refused | UdpKind::Auth => return res,
                    _ => log::warn(format!(
                        "  through the tunnel: {} — retrying directly (bootstrap path)",
                        res.detail.clone().unwrap_or_default()
                    )),
                }
            }
            Err(e) => log::warn(format!(
                "  cannot start the CONNECT forwarder through Surge: {e}"
            )),
        }
    }
    log::info(format!(
        "{}{sibling_note}",
        if had_listener {
            "  route: direct to NodeMaven (Surge's listener answered but its tunnel route \
             failed — bootstrap dial; is the profile active and the handshake up?)"
        } else {
            "  route: direct to NodeMaven (bootstrap path — no usable Surge listener)"
        }
    ));
    udp::check(
        &nm.username,
        &nm.password,
        &nm.host,
        udp_port,
        &nm.host_ips,
        &nm.host_ips,
        timeout,
    )
}

/// The GUI only. Mullvad's root LaunchDaemon survives quitting the app and
/// its argv contains "Mullvad VPN.app" (…/Mullvad VPN.app/Contents/Resources/
/// mullvad-daemon -vv), so `pgrep -f "Mullvad VPN.app"` false-positives
/// (field report 2026-12-25: hint said "running" with the GUI quit). Exact
/// process-name match is the discriminator Mullvad's own installer uses
/// (`pkill -x "Mullvad VPN"`).
fn mullvad_app_running() -> bool {
    pgrep_exact("Mullvad VPN")
}

/// The background daemon: starts at boot, survives GUI quit, and says
/// nothing about whether the tunnel is up.
fn mullvad_daemon_running() -> bool {
    pgrep_exact("mullvad-daemon")
}

fn pgrep_exact(name: &str) -> bool {
    std::process::Command::new("pgrep")
        .args(["-x", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn config_cmd(a: ConfigArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.state_dir);
    match a.action {
        ConfigAction::Init(i) => config_init(&dir, i),
        ConfigAction::Show(s) => config_show(&dir, s),
        ConfigAction::Path => {
            log::info(config::file(&dir).display());
            Ok(0)
        }
        ConfigAction::Clear => {
            let p = config::file(&dir);
            if config::clear(&dir)? {
                log::ok(format!("  removed {}", p.display()));
            } else {
                log::info(format!("  nothing to remove at {}", p.display()));
            }
            Ok(0)
        }
    }
}

/// `setup`'s flags, asked once and stored at 0600 for every later run.
fn config_init(dir: &std::path::Path, a: ConfigInitArgs) -> Result<i32> {
    let mut cfg = config::load(dir)?.unwrap_or_default();
    log::step("saving the setup flags (0600, this machine only)");

    cfg.mullvad_account = a
        .mullvad_account
        .or(cfg.mullvad_account)
        .or_else(|| ask("Mullvad account number (16 digits)", false));
    if let Some(acc) = &cfg.mullvad_account {
        if acc.len() != 16 || !acc.chars().all(|c| c.is_ascii_digit()) {
            log::warn(format!("  account {acc:?} is not 16 digits - saved anyway"));
        }
    }

    // The gateway login is the *Proxy Username* from the dashboard. An e-mail
    // is folded (`name@domain.com` -> `name_domain_com`) because that is what
    // the dashboard shows for most accounts; a value without '@' is trusted
    // as-is. Getting this wrong is the 0x01 field bug, so it is printed.
    let raw = a
        .nm_user
        .or_else(|| cfg.nm_user.clone())
        .or_else(|| ask("NodeMaven Proxy Username (dashboard -> Proxy Setup)", false));
    if let Some(raw) = raw {
        let login = nodemaven::normalize_login(&raw);
        if let Some(note) = &login.note {
            log::info(format!("  {note}"));
        }
        nodemaven::validate_login(&login.value)?;
        cfg.nm_user = Some(login.value);
    }
    cfg.nm_pass = a
        .nm_pass
        .or(cfg.nm_pass)
        .or_else(|| ask("NodeMaven Proxy Password", true));

    cfg.location = a
        .location
        .or(cfg.location)
        .or_else(|| ask("Residential location (e.g. UK or UK/London)", false));
    cfg.isp = a
        .isp
        .or(cfg.isp)
        .or_else(|| ask("Carrier filter (empty = any, e.g. bt)", false));
    cfg.mullvad_location = a.mullvad_location.or(cfg.mullvad_location).or_else(|| {
        ask(
            "Mullvad exit (empty = same country, e.g. Norway/Oslo)",
            false,
        )
    });
    cfg.conf = a.conf.or(cfg.conf).or_else(|| {
        ask(
            "Surge profile to merge into (empty = print to stdout)",
            false,
        )
    });
    cfg.tcp_ports = a.tcp_ports.or(cfg.tcp_ports);

    if a.no_install_service {
        cfg.install_service = Some(false);
    } else if cfg.install_service.is_none() {
        cfg.install_service = Some(true);
    }

    // Opt-in (default off, unlike install_service): only an explicit flag
    // changes it; a previously saved value survives a bare re-init.
    if a.no_dns_fallback {
        cfg.dns_fallback = Some(false);
    } else if a.dns_fallback {
        cfg.dns_fallback = Some(true);
    }

    // Leak guard is default-ON: only an explicit flag writes a value; a
    // previously saved choice survives a bare re-init.
    if a.no_leak_guard {
        cfg.leak_guard = Some(false);
    } else if a.leak_guard {
        cfg.leak_guard = Some(true);
    }

    let path = config::save(dir, &cfg)?;
    log::ok(format!("  saved {}", path.display()));
    log::info("");
    for (k, v) in describe(&config::masked(&cfg)) {
        log::info(format!("    {k:18} {v}"));
    }
    log::info("");
    log::info("  `surgechain setup` now uses these unless a flag overrides one.");

    if a.no_check {
        return Ok(0);
    }
    let (Some(user), Some(pass), Some(location)) = (
        cfg.nm_user.as_deref(),
        cfg.nm_pass.as_deref(),
        cfg.location.as_deref(),
    ) else {
        log::warn("  no credential test: username, password or location is missing");
        return Ok(0);
    };
    log::step("testing the saved credentials (one SOCKS5 request)");
    let loc = nodemaven::parse_location(location)?;
    let opts = UsernameOptions {
        sid: Some(nodemaven::new_sid()),
        isp: cfg.isp.clone(),
        zip: None,
        filter: "medium".into(),
        speed_fast: false,
        mobile: false,
        ipv4_only: false,
        ttl: None,
        norotate: false,
        rotating: false,
    };
    let username = nodemaven::build_username(user, &loc, &opts)?;
    log::info(format!("  username sent: {username}"));
    let res = nm_check_routed(
        &username,
        pass,
        crate::NODEMAVEN_HOST,
        crate::NODEMAVEN_SOCKS_PORT,
        Duration::from_secs(25),
        nodemaven::Transport::Socks5,
    );
    match res.kind {
        nodemaven::CheckKind::Ok => {
            log::ok(format!(
                "  auth ok, exit {} - {}",
                res.ip.clone().unwrap_or_default(),
                res.detail.clone().unwrap_or_default()
            ));
            Ok(0)
        }
        nodemaven::CheckKind::Auth => {
            log::error(format!("  {}", res.detail.clone().unwrap_or_default()));
            if let Some(h) = res.hint() {
                log::info(format!("  {h}"));
            }
            log::info(
                "  nothing else was changed; fix the pair and run `surgechain config init` again",
            );
            Ok(2)
        }
        kind => {
            log::warn(format!(
                "  not verified ({kind:?}): {}",
                res.detail.clone().unwrap_or_default()
            ));
            if let Some(h) = res.hint() {
                log::info(format!("  {h}"));
            }
            log::info("  the values were saved regardless; `surgechain setup` repeats this test");
            Ok(0)
        }
    }
}

fn config_show(dir: &std::path::Path, a: ConfigShowArgs) -> Result<i32> {
    let path = config::file(dir);
    let Some(cfg) = config::load(dir)? else {
        log::info(format!(
            "  no config at {} - run `surgechain config init`",
            path.display()
        ));
        return Ok(0);
    };
    let mode = crate::util::fs::mode_of(&path).map(|m| format!("{:04o}", m & 0o777));
    log::info(format!(
        "{}  ({})",
        path.display(),
        mode.unwrap_or_else(|| "unknown mode".into())
    ));
    // A password on a pipe reaches files and scrollback; a terminal does not
    // keep it either way, so --secrets is only honoured on one.
    let show_secret = a.secrets && std::io::stdout().is_terminal();
    if a.secrets && !show_secret {
        log::warn("  --secrets ignored: stdout is not a terminal");
    }
    let view = if show_secret {
        &cfg
    } else {
        &config::masked(&cfg)
    };
    for (k, v) in describe(view) {
        log::info(format!("  {k:18} {v}"));
    }
    if config::is_world_readable(&path) {
        log::warn(format!(
            "  this file is readable by other users: chmod 600 '{}'",
            path.display()
        ));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state.json shape tests/relay.rs uses (fake credentials).
    const STATE_FIXTURE: &str = r#"{
  "version": "1.0.0",
  "created": "2026-01-01T00:00:00.000+00:00",
  "mullvad_account": "1234567890123456",
  "wireguard": {
    "private_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
    "self_ip": "10.69.122.190",
    "self_ip_v6": "fc00:bbbb:bbbb:bb01::6:7abd",
    "dns": "10.64.0.1",
    "mtu": 1280,
    "device_id": "dev-id-1",
    "device_name": "surgechain"
  },
  "relay": {
    "hostname": "no-osl-wg-001",
    "location": "no-osl",
    "ipv4": "192.0.2.10",
    "ipv6": null,
    "public_key": "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=",
    "tcp_port": 443
  },
  "bridge": {
    "listen_host": "127.0.0.1",
    "listen_port": 51820,
    "tcp_ports": [443, 80, 5001],
    "idle_reconnect": 0.0
  },
  "nodemaven": {
    "base_user": "testuser",
    "password": "testpass",
    "username": "testuser-country-no-sid-abcdefghijklm",
    "sid": "abcdefghijklm",
    "location": {"country": "no", "region": null, "city": null, "raw": "Norway"},
    "location_label": "Norway",
    "host": "gate.nodemaven.com",
    "port": 1080,
    "proxy_name": "NodeMaven-NO"
  },
  "process_rule": null,
  "conf_path": null
}"#;

    fn common_for(dir: &Path) -> crate::cli::CommonArgs {
        crate::cli::CommonArgs {
            state_dir: dir.to_str().unwrap().to_string(),
            api_proxy: None,
            mullvad_account: None,
        }
    }

    fn dir_with(state: Option<&str>, config: Option<&str>) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        if let Some(s) = state {
            std::fs::write(d.path().join("state.json"), s).unwrap();
        }
        if let Some(c) = config {
            std::fs::write(d.path().join("config.json"), c).unwrap();
        }
        d
    }

    /// Slice 43: the account setup saved is used without prompting. Every
    /// case here FINDS an account, so `ask` (terminal-only) is never reached.
    #[test]
    fn the_account_flag_wins_over_both_saved_files() {
        let d = dir_with(
            Some(STATE_FIXTURE),
            Some(r#"{"mullvad_account":"9999999999999999"}"#),
        );
        let mut c = common_for(d.path());
        c.mullvad_account = Some("1111111111111111".into());
        assert_eq!(account_or_ask(&c).unwrap(), "1111111111111111");
    }

    #[test]
    fn the_state_account_wins_over_config() {
        let d = dir_with(
            Some(STATE_FIXTURE),
            Some(r#"{"mullvad_account":"9999999999999999"}"#),
        );
        assert_eq!(
            account_or_ask(&common_for(d.path())).unwrap(),
            "1234567890123456"
        );
    }

    #[test]
    fn the_config_account_is_used_when_state_has_none() {
        let no_account = STATE_FIXTURE.replace(
            "\"mullvad_account\": \"1234567890123456\"",
            "\"mullvad_account\": null",
        );
        let d = dir_with(
            Some(&no_account),
            Some(r#"{"mullvad_account":"9999999999999999"}"#),
        );
        assert_eq!(
            account_or_ask(&common_for(d.path())).unwrap(),
            "9999999999999999"
        );
    }

    #[test]
    fn nm_proxy_prefers_the_full_state_username() {
        let d = dir_with(
            Some(STATE_FIXTURE),
            Some(r#"{"nm_user":"base","nm_pass":"cfgpass"}"#),
        );
        let url = nm_proxy_from_dir(d.path()).unwrap();
        assert!(url.starts_with("socks5h://"), "{url}");
        assert!(
            url.contains("testuser-country-no-sid-abcdefghijklm"),
            "{url}"
        );
    }

    #[test]
    fn nm_proxy_falls_back_to_the_config_base_login() {
        let d = dir_with(None, Some(r#"{"nm_user":"base","nm_pass":"cfgpass"}"#));
        let url = nm_proxy_from_dir(d.path()).unwrap();
        assert!(url.contains("base:cfgpass@"), "{url}");
        assert!(url.contains("gate.nodemaven.com:1080"), "{url}");
    }

    #[test]
    fn nm_proxy_is_none_without_saved_credentials() {
        let d = dir_with(None, None);
        assert!(nm_proxy_from_dir(d.path()).is_none());
    }

    /// The API retry hands NodeMaven's credentials to reqwest as a URL; a
    /// password with `@`/`/`/`:` in it must survive that trip.
    #[test]
    fn the_api_proxy_url_encodes_the_credentials() {
        let url = nm_proxy_url("user_gb", "p@ss/w:rd", "gate.nodemaven.com", 1080).unwrap();
        assert!(url.starts_with("socks5h://user_gb:"), "{url}");
        assert!(url.contains("gate.nodemaven.com:1080"), "{url}");
        assert!(!url.contains("p@ss"), "password was not encoded: {url}");

        let parsed = reqwest::Url::parse(&url).unwrap();
        assert_eq!(parsed.username(), "user_gb");
        // `Url` keeps the encoded form; the client decodes it when it dials.
        assert_eq!(parsed.password(), Some("p%40ss%2Fw%3Ard"));
        // And the normalizer keeps it as a remote-DNS SOCKS proxy.
        assert_eq!(crate::net::normalize_proxy_url(&url).unwrap(), url);
    }

    #[test]
    fn the_placeholder_relay_cannot_be_mistaken_for_a_real_one() {
        let data = placeholder_relays();
        let relay = &data.wireguard.relays[0];
        assert_eq!(relay.ipv4_addr_in, "192.0.2.10"); // TEST-NET-1
        assert!(relay.active);
        // It still resolves through the same name lookup the real list uses.
        let picked = pick_relay(&data, Some("Norway/Oslo"), &mut OsRng).unwrap();
        assert_eq!(picked.hostname, "no-osl-wg-001");
    }

    /// Field report 2026-12-25: the GUI was quit but the hint said "the
    /// Mullvad app is running" — `pgrep -f` matched the root daemon, whose
    /// argv contains "Mullvad VPN.app". Linux-only: a fake daemon inside
    /// such a path must NOT count as the app; a fake GUI process must.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_daemon_alone_is_not_the_app() {
        let tmp = tempfile::tempdir().unwrap();
        let sleep = if Path::new("/bin/sleep").exists() {
            "/bin/sleep"
        } else {
            "/usr/bin/sleep"
        };
        let daemon_dir = tmp.path().join("Mullvad VPN.app/Contents/Resources");
        std::fs::create_dir_all(&daemon_dir).unwrap();
        let daemon = daemon_dir.join("mullvad-daemon");
        let gui = tmp.path().join("Mullvad VPN");
        std::fs::copy(sleep, &daemon).unwrap();
        std::fs::copy(sleep, &gui).unwrap();

        let mut d = std::process::Command::new(&daemon)
            .arg("30")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(mullvad_daemon_running(), "the fake daemon must be visible");
        assert!(
            !mullvad_app_running(),
            "daemon argv contains 'Mullvad VPN.app' but the GUI is not running"
        );

        let mut g = std::process::Command::new(&gui).arg("30").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(mullvad_app_running(), "the fake GUI must count as the app");

        let _ = d.kill();
        let _ = d.wait();
        let _ = g.kill();
        let _ = g.wait();
    }
}
