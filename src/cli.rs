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
    /// New NodeMaven session → new residential IP
    Rotate(RotateArgs),
    /// Switch Mullvad relay / TCP port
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
    /// Default: same country as --location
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
    /// (needs --yes)
    #[arg(long)]
    pub evict: Option<String>,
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
