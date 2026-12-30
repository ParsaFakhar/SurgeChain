//! Command-line interface (clap). Mirrors the Python argparse surface:
//! setup rotate relay verify devices evict locations show service bridge.
//! Deliberate differences (audit A7/A8): `evict` requires an explicit target
//! plus `--yes`; `setup --yes` defaults to FALSE and eviction additionally
//! needs `--evict <id-or-name>`. Python's `--ask` flag is gone with the
//! implicit-newest default.

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "surgechain",
    version,
    about = "Mullvad WireGuard-over-TCP → NodeMaven residential, for Surge on macOS."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Provision everything and write the Surge profile
    Setup(Box<SetupArgs>),
    /// Put this binary on PATH (and point the LaunchAgent at it)
    Install(InstallArgs),
    /// New NodeMaven session → new residential IP
    Rotate(RotateArgs),
    /// Rotate Mullvad server: another relay in the same location by default;
    /// --mullvad-location changes city/country; also switches TCP ports
    Relay(RelayArgs),
    /// Handshake + tunnel DNS + NodeMaven checks
    Verify(VerifyArgs),
    /// List Mullvad device slots
    Devices(DevicesArgs),
    /// Delete one explicitly named device (requires --yes)
    Evict(EvictArgs),
    /// List Mullvad relay locations
    Locations(LocationsArgs),
    /// Print state or the rendered profile
    Show(ShowArgs),
    /// Control the LaunchAgent
    Service(ServiceArgs),
    /// Run the UDP-over-TCP shim in the foreground
    Bridge(BridgeArgs),
    /// Find (and with --fix remove) what a `sudo` run left behind
    Doctor(DoctorArgs),
    /// Save the setup flags once (0600) instead of retyping them
    Config(ConfigArgs),
}

/// Arguments shared by every command that talks to the Mullvad API.
#[derive(Args, Clone)]
pub struct CommonArgs {
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
    /// Proxy for api.mullvad.net, e.g. http://127.0.0.1:6152 or
    /// socks5://user:pass@host:1080
    #[arg(long, env = "SURGECHAIN_API_PROXY")]
    pub api_proxy: Option<String>,
    /// 16-digit Mullvad account number (or MULLVAD_ACCOUNT)
    #[arg(long, env = "MULLVAD_ACCOUNT")]
    pub mullvad_account: Option<String>,
}

/// NodeMaven targeting flags (Python `add_nm`).
#[derive(Args, Clone)]
pub struct NmArgs {
    /// NodeMaven base username (or NODEMAVEN_USER)
    #[arg(long, env = "NODEMAVEN_USER")]
    pub nm_user: Option<String>,
    /// NodeMaven password (or NODEMAVEN_PASS)
    #[arg(long, env = "NODEMAVEN_PASS")]
    pub nm_pass: Option<String>,
    #[arg(long, default_value = crate::NODEMAVEN_HOST)]
    pub nm_host: String,
    #[arg(long, default_value_t = crate::NODEMAVEN_SOCKS_PORT)]
    pub nm_port: u16,
    /// Full proxy `host:port:user:pass` (e.g.
    /// gate.nodemaven.com:8080:USER-country-gb-zip-DH4-sid-…-norotate-true:PASS).
    /// Overrides --nm-host/--nm-port/--nm-user/--nm-pass and the targeting
    /// flags; the username tokens become the sticky template `rotate` keeps
    /// (new sid each rotate). Port 8080 = HTTP (Multilogin), 1080 = SOCKS5.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Force the proxy protocol when --proxy's port is ambiguous
    /// (socks5 | http). Default: inferred from the port.
    #[arg(long, value_parser = ["socks5", "http"])]
    pub proxy_transport: Option<String>,
    /// Session id (13 chars); default: random
    #[arg(long)]
    pub sid: Option<String>,
    /// Carrier filter, e.g. bt, verizon
    #[arg(long)]
    pub isp: Option<String>,
    /// ZIP targeting (replaces region/city)
    #[arg(long)]
    pub zip: Option<String>,
    /// IP quality filter
    #[arg(long, default_value = "medium", value_parser = ["medium", "low", "high", "none"])]
    pub filter: String,
    /// Add -speed-fast
    #[arg(long)]
    pub speed_fast: bool,
    /// Mobile IPs instead of residential
    #[arg(long)]
    pub mobile: bool,
    #[arg(long)]
    pub ipv4_only: bool,
    /// Sticky session lifetime in seconds (60-86400)
    #[arg(long)]
    pub ttl: Option<i64>,
    /// Never substitute a new IP
    #[arg(long)]
    pub norotate: bool,
    /// New IP every request (no sid)
    #[arg(long)]
    pub rotating: bool,
    /// Surge policy name (default NodeMaven-<CC>)
    #[arg(long)]
    pub proxy_name: Option<String>,
    #[arg(long)]
    pub no_proxy_check: bool,
}

/// WireGuard / shim flags (Python `add_wg`).
#[derive(Args, Clone)]
pub struct WgArgs {
    /// Relay: 'Norway', 'Norway/Oslo', 'no-osl' or 'no-osl-wg-001'.
    /// Default: setup = same country as --location; relay = the current
    /// location, on a DIFFERENT server than the one in use
    #[arg(long)]
    pub mullvad_location: Option<String>,
    /// Comma-separated udp2tcp ports, tried in order. Setup default:
    /// 443,80,5001; `relay` keeps the configured ports when omitted (A4)
    #[arg(long)]
    pub tcp_ports: Option<String>,
    #[arg(long, default_value = "127.0.0.1")]
    pub listen_host: String,
    #[arg(long, default_value_t = crate::DEFAULT_LOCAL_UDP)]
    pub listen_port: u16,
    /// Close the TCP connection after this many idle seconds (0 = never)
    #[arg(long, default_value_t = 0.0)]
    pub idle_reconnect: f64,
    #[arg(long, default_value = crate::WG_DNS)]
    pub dns: String,
    #[arg(long, default_value_t = 1280)]
    pub mtu: u16,
    /// Skip the (session-disrupting) WireGuard probe
    #[arg(long)]
    pub no_wg_check: bool,
    #[arg(long, default_value_t = 8.0)]
    pub timeout: f64,
}

#[derive(Args)]
pub struct SetupArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub nm: NmArgs,
    #[command(flatten)]
    pub wg: WgArgs,
    /// 'Norway' | 'Norway/Oslo' | 'US/California/Los Angeles' | 'no'.
    /// Asked interactively if omitted
    #[arg(long)]
    pub location: Option<String>,
    /// Path to the Surge profile to merge into (e.g. Test.conf)
    #[arg(long)]
    pub conf: Option<String>,
    /// Full Surge PROCESS-NAME rule line
    #[arg(long)]
    pub process_rule: Option<String>,
    /// Install + start the LaunchAgent for the shim
    #[arg(long)]
    pub install_service: bool,
    /// Rotate the key on an existing device instead of creating one
    #[arg(long)]
    pub reuse_device: Option<String>,
    /// Explicit device id or name to delete when all slots are used
    /// (needs --yes; wins over auto-evict)
    #[arg(long)]
    pub evict: Option<String>,
    /// Refuse to free a slot automatically when all device slots are used.
    /// Default: setup deletes the NEWEST device this Mac is not using (a
    /// leftover from an earlier run), with a loud warning, then registers
    #[arg(long)]
    pub no_auto_evict: bool,
    /// Confirm device deletion (default: refuse; Python defaulted to yes)
    #[arg(long)]
    pub yes: bool,
    #[arg(long)]
    pub no_verify: bool,
    /// No API writes; fake tunnel IPs
    #[arg(long)]
    pub dry_run: bool,
    /// Local relays JSON (for --dry-run/offline)
    #[arg(long)]
    pub relay_cache: Option<String>,
    /// Append the system DNS servers to [General] dns-server (opt-in: Surge
    /// queries all servers concurrently and the first valid answer wins, so
    /// the ISP sees the queries and a poisoned answer could win)
    #[arg(long)]
    pub dns_fallback: bool,
    /// Render the pre-leak-guard profile (no UDP REJECT / hijack-dns /
    /// encrypted DNS / DOH rule / [Host] pin). For hostile-network
    /// debugging; persisted, rotate/relay keep it
    #[arg(long)]
    pub no_leak_guard: bool,
}

#[derive(Args)]
pub struct InstallArgs {
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
    /// Directory to install into (default: where the agent already points,
    /// else a writable directory already on PATH, else ~/bin)
    #[arg(long, value_name = "DIR")]
    pub dir: Option<String>,
    /// Do not edit ~/.zshrc / ~/.bash_profile when the directory is not on PATH
    #[arg(long)]
    pub no_path: bool,
    /// Copy the binary and fix PATH, but leave the LaunchAgent alone
    #[arg(long)]
    pub no_service: bool,
    /// Print the plan; write nothing
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args)]
pub struct DoctorArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Repair what can be repaired: a stale installed binary, a drifted plist,
    /// a dead agent, a stale shim, a profile from another device, root-owned files
    #[arg(long)]
    pub fix: bool,
    /// With --fix, also delete a root-owned state.json (costs a device slot)
    #[arg(long)]
    pub purge_state: bool,
    /// Try every route to api.mullvad.net (direct, NodeMaven, --api-proxy)
    /// and print the full error of each. Writes nothing
    #[arg(long)]
    pub network: bool,
    /// The build that should be deployed (default: the running binary).
    /// Use it after `cargo build --release` so `--fix` copies the NEW build
    #[arg(long, value_name = "PATH")]
    pub from: Option<String>,
}

#[derive(Args)]
pub struct RotateArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub nm: NmArgs,
}

#[derive(Args)]
pub struct RelayArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub wg: WgArgs,
}

#[derive(Args)]
pub struct VerifyArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[command(flatten)]
    pub wg: WgArgs,
    #[arg(long)]
    pub no_proxy_check: bool,
    /// Skip the [4/4] UDP-relay check (SOCKS5 UDP ASSOCIATE + DNS whoami
    /// through the gateway). The check proves WebRTC UDP can ride the
    /// residential exit; skip it on networks that block all UDP
    #[arg(long)]
    pub no_udp_check: bool,
    /// Non-destructive liveness: TCP connect to the relay ports only (E9);
    /// skips the session-taking handshake probe and the proxy check
    #[arg(long)]
    pub tcp_only: bool,
}

#[derive(Args)]
pub struct DevicesArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Args)]
pub struct EvictArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Device id to delete (exclusive with --name)
    #[arg(long, conflicts_with = "name")]
    pub device_id: Option<String>,
    /// Device name to delete (exclusive with --device-id)
    #[arg(long)]
    pub name: Option<String>,
    /// Required confirmation; nothing is deleted without it
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args)]
pub struct LocationsArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Args)]
pub struct ShowArgs {
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
    /// Print the rendered profile instead of the state
    #[arg(long)]
    pub conf_only: bool,
    /// Include secrets (private key, password, account)
    #[arg(long)]
    pub secrets: bool,
}

#[derive(Args)]
pub struct ServiceArgs {
    pub action: ServiceAction,
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
}

#[derive(ValueEnum, Clone, Copy)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Uninstall => "uninstall",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Status => "status",
        }
    }
}

#[derive(Args)]
pub struct BridgeArgs {
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
    #[arg(long)]
    pub quiet: bool,
}

/// `surgechain config`: the setup flags, saved once at 0600.
#[derive(Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
    /// State directory
    #[arg(long, default_value = "~/.surgechain")]
    pub state_dir: String,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Ask for the values setup needs, test the credentials, save them
    Init(ConfigInitArgs),
    /// Print the saved values (password masked unless --secrets)
    Show(ConfigShowArgs),
    /// Print the file path
    Path,
    /// Delete the file
    Clear,
}

/// Same names as `setup`, so a working setup line can be pasted here.
#[derive(Args)]
pub struct ConfigInitArgs {
    #[arg(long)]
    pub mullvad_account: Option<String>,
    /// NodeMaven *Proxy Username* (dashboard -> Proxy Setup). An e-mail is
    /// folded to `name_domain_com`; the account login is a different pair
    #[arg(long)]
    pub nm_user: Option<String>,
    #[arg(long)]
    pub nm_pass: Option<String>,
    /// Residential location, e.g. 'UK'
    #[arg(long)]
    pub location: Option<String>,
    /// Carrier filter, e.g. bt
    #[arg(long)]
    pub isp: Option<String>,
    /// Mullvad exit, e.g. 'Norway/Oslo'
    #[arg(long)]
    pub mullvad_location: Option<String>,
    /// Surge profile to merge into
    #[arg(long)]
    pub conf: Option<String>,
    /// Shim TCP ports, e.g. 443,80,5001
    #[arg(long)]
    pub tcp_ports: Option<String>,
    /// Do not remember `--install-service`
    #[arg(long)]
    pub no_install_service: bool,
    /// Remember `setup --dns-fallback` ([General] dns-server ", system";
    /// opt-in: the ISP sees the queries and a poisoned answer could win)
    #[arg(long)]
    pub dns_fallback: bool,
    /// Forget a previously remembered `--dns-fallback`
    #[arg(long)]
    pub no_dns_fallback: bool,
    /// Remember the leak-guard profile ON (the default)
    #[arg(long)]
    pub leak_guard: bool,
    /// Remember `setup --no-leak-guard` (pre-leak-guard rendering)
    #[arg(long)]
    pub no_leak_guard: bool,
    /// Skip the credential test (needs a route to gate.nodemaven.com)
    #[arg(long)]
    pub no_check: bool,
}

#[derive(Args)]
pub struct ConfigShowArgs {
    /// Print the password too (uses the terminal, not the log file)
    #[arg(long)]
    pub secrets: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Command {
        Cli::try_parse_from(std::iter::once("surgechain").chain(args.iter().copied()))
            .expect("should parse")
            .command
    }

    #[test]
    fn setup_defaults_match_python() {
        let Command::Setup(a) = parse(&["setup", "--location", "Norway"]) else {
            panic!("wrong variant")
        };
        assert_eq!(a.common.state_dir, "~/.surgechain");
        assert!(
            a.wg.tcp_ports.is_none(),
            "setup applies 443,80,5001 at runtime"
        );
        assert_eq!(a.wg.listen_port, crate::DEFAULT_LOCAL_UDP);
        assert_eq!(a.wg.mtu, 1280);
        assert_eq!(a.wg.dns, crate::WG_DNS);
        assert_eq!(a.wg.timeout, 8.0);
        assert_eq!(a.nm.filter, "medium");
        assert_eq!(a.nm.nm_host, crate::NODEMAVEN_HOST);
        assert_eq!(a.nm.nm_port, crate::NODEMAVEN_SOCKS_PORT);
        assert!(
            !a.yes,
            "eviction confirmation must default to FALSE (A7/A8)"
        );
        assert!(!a.dry_run);
        assert!(a.evict.is_none());
    }

    #[test]
    fn setup_yes_and_evict_are_explicit() {
        let Command::Setup(a) = parse(&["setup", "--location", "no", "--yes", "--evict", "dev1"])
        else {
            panic!("wrong variant")
        };
        assert!(a.yes);
        assert_eq!(a.evict.as_deref(), Some("dev1"));
    }

    #[test]
    fn no_auto_evict_flag_parses() {
        let Command::Setup(a) = parse(&["setup", "--location", "no", "--no-auto-evict"]) else {
            panic!("wrong variant")
        };
        assert!(a.no_auto_evict);
        let Command::Setup(b) = parse(&["setup", "--location", "no"]) else {
            panic!("wrong variant")
        };
        assert!(
            !b.no_auto_evict,
            "auto-evict is the setup default (LAST_RUN 2026-12-26)"
        );
    }

    #[test]
    fn evict_target_flags_conflict() {
        let e = Cli::try_parse_from(["surgechain", "evict", "--device-id", "x", "--name", "y"])
            .err()
            .expect("parse should fail");
        assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn filter_choices_are_enforced() {
        assert!(Cli::try_parse_from(["surgechain", "setup", "--filter", "bogus"]).is_err());
        let Command::Setup(a) = parse(&["setup", "--filter", "low"]) else {
            panic!("wrong variant")
        };
        assert_eq!(a.nm.filter, "low");
    }

    #[test]
    fn subcommand_is_required() {
        let e = Cli::try_parse_from(["surgechain"])
            .err()
            .expect("parse should fail");
        assert!(matches!(
            e.kind(),
            clap::error::ErrorKind::MissingSubcommand
                | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        ));
    }

    #[test]
    fn version_flag_works() {
        let e = Cli::try_parse_from(["surgechain", "--version"])
            .err()
            .expect("parse should fail");
        assert_eq!(e.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    #[test]
    fn service_actions_are_a_closed_set() {
        assert!(Cli::try_parse_from(["surgechain", "service", "bogus"]).is_err());
        let Command::Service(a) = parse(&["service", "restart"]) else {
            panic!("wrong variant")
        };
        assert_eq!(a.action.as_str(), "restart");
    }

    #[test]
    fn show_defaults_redact() {
        let Command::Show(a) = parse(&["show"]) else {
            panic!("wrong variant")
        };
        assert!(!a.secrets);
        assert!(!a.conf_only);
    }

    #[test]
    fn rotate_takes_nm_flags() {
        let Command::Rotate(a) = parse(&[
            "rotate",
            "--sid",
            "abcdefghijklm",
            "--ttl",
            "500",
            "--no-proxy-check",
        ]) else {
            panic!("wrong variant")
        };
        assert_eq!(a.nm.sid.as_deref(), Some("abcdefghijklm"));
        assert_eq!(a.nm.ttl, Some(500));
        assert!(a.nm.no_proxy_check);
    }

    #[test]
    fn relay_keeps_ports_when_flag_absent() {
        // A4: no argparse default means `relay` cannot silently reset ports.
        let Command::Relay(a) = parse(&["relay"]) else {
            panic!("wrong variant")
        };
        assert!(a.wg.tcp_ports.is_none());
        let Command::Relay(a) = parse(&["relay", "--tcp-ports", "80,443"]) else {
            panic!("wrong variant")
        };
        assert_eq!(a.wg.tcp_ports.as_deref(), Some("80,443"));
    }

    #[test]
    fn config_init_takes_the_setup_flags() {
        let Command::Config(c) = parse(&[
            "config",
            "init",
            "--nm-user",
            "a_b_c",
            "--location",
            "UK",
            "--nm-pass",
            "pw",
        ]) else {
            panic!("wrong variant")
        };
        let ConfigAction::Init(i) = c.action else {
            panic!("wrong action")
        };
        assert_eq!(i.nm_user.as_deref(), Some("a_b_c"));
        assert_eq!(i.location.as_deref(), Some("UK"));
        assert!(!i.no_check);
    }

    #[test]
    fn verify_tcp_only_flag_parses() {
        let Command::Verify(a) = parse(&["verify", "--tcp-only"]) else {
            panic!("wrong variant")
        };
        assert!(a.tcp_only);
        let Command::Verify(a) = parse(&["verify"]) else {
            panic!("wrong variant")
        };
        assert!(!a.tcp_only);
    }
}
