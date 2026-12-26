//! surgechain — a WireGuard-over-TCP transport chain for Surge on macOS.
//!
//! Layout:
//!   crypto    X25519 / ChaCha20-Poly1305 / BLAKE2s / WireGuard KDF
//!   wg        Noise IKpsk2 initiator, message formats, verify probe
//!   tun       the local UDP-over-TCP shim (the "obfuscation layer")
//!   net       HTTP client with proxy support
//!   mullvad   account, device and relay API
//!   surge     Surge profile parsing, merging and rendering
//!   state     persisted state (atomic, 0600)
//!   service   macOS LaunchAgent management
//!   cli       argument parsing and command dispatch

pub mod cli;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod deploy;
pub mod doctor;
pub mod error;
pub mod install;
pub mod log;
pub mod mullvad;
pub mod net;
pub mod nodemaven;
pub mod relay;
pub mod service;
pub mod state;
pub mod surge;
pub mod tun;
pub mod util;
pub mod wg;

pub use error::{Error, Result};

/// Version reported by `--version` and written into profiles.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default local UDP port that Surge's WireGuard endpoint points at.
pub const DEFAULT_LOCAL_UDP: u16 = 51820;

/// Mullvad's udp2tcp (tcp2udp) listeners, in the order we try them.
pub const UDP2TCP_PORTS: [u16; 3] = [443, 80, 5001];

/// Mullvad's in-tunnel DNS resolver. Only reachable through the tunnel.
pub const WG_DNS: &str = "10.64.0.1";

pub const NODEMAVEN_HOST: &str = "gate.nodemaven.com";
pub const NODEMAVEN_SOCKS_PORT: u16 = 1080;

pub const MULLVAD_API: &str = "https://api.mullvad.net";

/// Name of the WireGuard policy and its section inside the Surge profile.
pub const WG_POLICY_NAME: &str = "Mullvad";
pub const WG_SECTION_NAME: &str = "mullvad";

pub const PLIST_LABEL: &str = "net.surgechain.udp2tcp";
