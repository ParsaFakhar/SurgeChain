//! Command implementations. Python's `cmd_*` functions, with the audit fixes
//! wired in: state is atomic+0600 (A5), profile writes merge inside managed
//! markers (A1/A2), eviction is explicit+confirmed (A7/A8), and every failure
//! is a `Result` — only `main` picks an exit code (A13).

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use rand_core::OsRng;

use crate::cli::{
    BridgeArgs, Command, DevicesArgs, EvictArgs, LocationsArgs, RelayArgs, RotateArgs, SetupArgs,
    ShowArgs, VerifyArgs,
};
use crate::crypto::x25519::Keypair;
use crate::mullvad::{self, Device, Mullvad, RegisterOptions, RelayList};
use crate::nodemaven::{self, UsernameOptions};
use crate::relay::pick_relay;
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
        Command::Setup(a) => setup(*a),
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
        wg_mtu: s.wireguard.mtu,
        wg_device_id: s.wireguard.device_id.clone().unwrap_or_default(),
        bridge_listen_host: s.bridge.listen_host.clone(),
        bridge_listen_port: s.bridge.listen_port,
        nm_proxy_name: s.nodemaven.proxy_name.clone(),
        nm_host: s.nodemaven.host.clone(),
        nm_port: s.nodemaven.port,
        nm_username: s.nodemaven.username.clone(),
        nm_password: s.nodemaven.password.clone(),
        nm_country_label: s.nodemaven.location_label.clone(),
        process_rule: s.process_rule.clone().unwrap_or_default(),
    }
}

/// Merge the managed block into the configured profile, if any (A1: never
/// replace the file wholesale).
fn rewrite_conf(s: &State) -> Result<()> {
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

/// Python `_verify`: WireGuard probe through the shim + NodeMaven egress
/// check. `quick` skips the data-plane DNS wait and the proxy check.
fn verify(s: &State, timeout: f64, no_wg_check: bool, no_proxy_check: bool, quick: bool) -> bool {
    let mut ok = true;
    if !no_wg_check {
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
                log::ok(format!("data plane: DNS through the tunnel answered {dns}"));
            } else if let Some(err) = res.error {
                log::warn(err);
                ok = false;
            }
        } else {
            log::error(res.error.unwrap_or_else(|| "handshake failed".into()));
            log::info("    is the shim running?  surgechain service start");
            log::info("    try another port:     surgechain relay --tcp-ports 80,443,5001");
            ok = false;
        }
    }
    if !quick && !no_proxy_check {
        let nm = &s.nodemaven;
        let res = nodemaven::check(
            &nm.username,
            &nm.password,
            &nm.host,
            nm.port,
            Duration::from_secs(25),
        );
        if res.ok {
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
            log::error(format!("NodeMaven: {}", res.detail.unwrap_or_default()));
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

fn account_or_ask(common: &crate::cli::CommonArgs) -> Result<String> {
    common
        .mullvad_account
        .clone()
        .or_else(|| ask("Mullvad account number (16 digits)", false))
        .ok_or_else(|| {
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

fn setup(a: SetupArgs) -> Result<i32> {
    let dir = state::expand_tilde(&a.common.state_dir);
    let mut account = a.common.mullvad_account.clone();
    if account.is_none() && !a.dry_run {
        account = ask("Mullvad account number (16 digits)", false);
    }
    let mv = Mullvad::with_defaults(account.as_deref(), a.common.api_proxy.as_deref())?;

    let location = a
        .location
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ask("Residential location (e.g. Norway or Norway/Oslo)", false))
        .ok_or_else(|| Error::user("--location is required, e.g. --location 'Norway/Oslo'"))?;
    let nm_user =
        a.nm.nm_user
            .clone()
            .or_else(|| ask("NodeMaven username", false));
    let nm_pass =
        a.nm.nm_pass
            .clone()
            .or_else(|| ask("NodeMaven password", true));
    let (nm_user, nm_pass) = match (nm_user, nm_pass) {
        (Some(u), Some(p)) => (u, p),
        _ => {
            return Err(Error::user(
                "NodeMaven credentials required: --nm-user and --nm-pass \
                 (or NODEMAVEN_USER / NODEMAVEN_PASS)",
            ))
        }
    };
    let loc = nodemaven::parse_location(&location)?;

    log::step("Mullvad: registering a dedicated WireGuard device");
    let (reg, relay_data) = if a.dry_run {
        let kp = Keypair::generate();
        let dev = Device {
            id: "dry-run".into(),
            name: Some("dry-run".into()),
            pubkey: Some(kp.public_base64()),
            hijack_dns: None,
            created: Some("now".into()),
            ipv4_address: Some("10.69.122.190/32".into()),
            ipv6_address: Some("fc00:bbbb:bbbb:bb01::6:7abd/128".into()),
        };
        let reg = mullvad::Registration {
            private_key: kp.secret_base64(),
            public_key: kp.public_base64(),
            device: dev,
        };
        let data = match &a.relay_cache {
            Some(path) => {
                let text = crate::util::fs::read_text(&state::expand_tilde(path), 8 * 1024 * 1024)?;
                serde_json::from_str::<RelayList>(&text)
                    .map_err(|e| Error::user(format!("relay cache {path}: {e}")))?
            }
            None => mv.relays()?,
        };
        (reg, data)
    } else {
        let opts = RegisterOptions {
            reuse: a.reuse_device.clone(),
            evict: a.evict.clone(),
            confirmed: a.yes,
        };
        let reg = mullvad::register_device(&mv, &opts)?;
        (reg, mv.relays()?)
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

    let sid = a.nm.sid.clone().unwrap_or_else(nodemaven::new_sid);
    let username = nodemaven::build_username(&nm_user, &loc, &nm_opts(&a.nm, sid.clone()))?;
    log::info(format!("  NodeMaven username: {username}"));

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

    let s = State {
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
            base_user: nm_user,
            password: nm_pass,
            username,
            sid,
            location: loc,
            location_label: location,
            host: a.nm.nm_host.clone(),
            port: a.nm.nm_port,
            proxy_name,
        },
        process_rule: a.process_rule.clone(),
        conf_path,
    };
    state::save(&dir, &s)?;

    if a.install_service {
        crate::service::ctl("install", &dir)?;
    } else {
        // Python restarted an already-installed agent here (macOS only).
        crate::service::restart_if_installed(&dir)?;
    }

    // Probe BEFORE the profile is written: Surge auto-reloads a changed
    // profile and the probe shares its static key (Python's ordering).
    let mut verified = true;
    if !a.no_verify {
        log::step("verifying (before the profile is written)");
        verified = verify(&s, a.wg.timeout, a.wg.no_wg_check, true, true);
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
    let base =
        a.nm.nm_user
            .clone()
            .unwrap_or_else(|| s.nodemaven.base_user.clone());
    let pwd =
        a.nm.nm_pass
            .clone()
            .unwrap_or_else(|| s.nodemaven.password.clone());
    let sid = a.nm.sid.clone().unwrap_or_else(nodemaven::new_sid);
    // As Python: targeting flags come from THIS invocation; options not
    // repeated fall back to defaults, not the previous session's values.
    let username =
        nodemaven::build_username(&base, &s.nodemaven.location, &nm_opts(&a.nm, sid.clone()))?;
    s.nodemaven.username = username;
    s.nodemaven.sid = sid.clone();
    s.nodemaven.base_user = base;
    s.nodemaven.password = pwd;
    state::save(&dir, &s)?;
    log::info(format!("new session {sid}"));
    log::info(format!("username: {}", s.nodemaven.username));
    if s.conf_path.is_some() {
        rewrite_conf(&s)?;
        log::info("reload the profile in Surge");
    }
    if !a.nm.no_proxy_check {
        let nm = &s.nodemaven;
        let res = nodemaven::check(
            &nm.username,
            &nm.password,
            &nm.host,
            nm.port,
            Duration::from_secs(25),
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
    let mv = Mullvad::with_defaults(s.mullvad_account.as_deref(), a.common.api_proxy.as_deref())?;
    let data = mv.relays()?;
    let want =
        a.wg.mullvad_location
            .clone()
            .unwrap_or_else(|| s.relay.location.clone());
    let r = pick_relay(&data, Some(&want), &mut OsRng)?;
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
    state::save(&dir, &s)?;
    log::info(format!(
        "relay → {} ({}) tcp {}",
        r.hostname, r.ipv4_addr_in, s.relay.tcp_port
    ));
    rewrite_conf(&s)?;
    crate::service::restart_if_installed(&dir)?;
    if !a.wg.no_wg_check {
        std::thread::sleep(Duration::from_secs(1));
        verify(&s, a.wg.timeout, false, true, true);
    }
    Ok(0)
}

fn verify_cmd(a: VerifyArgs) -> Result<i32> {
    let s = state::load(&state::expand_tilde(&a.common.state_dir))?;
    if a.tcp_only {
        return Ok(if tcp_liveness(&s, a.wg.timeout) { 0 } else { 2 });
    }
    Ok(
        if verify(&s, a.wg.timeout, a.wg.no_wg_check, a.no_proxy_check, false) {
            0
        } else {
            2
        },
    )
}

fn devices(a: DevicesArgs) -> Result<i32> {
    let account = account_or_ask(&a.common)?;
    let mv = Mullvad::with_defaults(Some(&account), a.common.api_proxy.as_deref())?;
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
    let account = account_or_ask(&a.common)?;
    let mv = Mullvad::with_defaults(Some(&account), a.common.api_proxy.as_deref())?;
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
    let mv = Mullvad::with_defaults(None, a.common.api_proxy.as_deref())?;
    let data = mv.relays()?;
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
    let handle = tun::start(cfg)?;
    if !a.quiet {
        log::info(format!(
            "udp2tcp shim on udp://{} — Ctrl-C to stop",
            handle.local_addr()
        ));
    }
    handle.wait()?;
    Ok(0)
}
