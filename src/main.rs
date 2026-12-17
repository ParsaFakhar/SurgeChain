//! CLI entry point: parse, dispatch, map errors to exit codes. Library code
//! never exits the process (audit A13); this is the only place that does.

use clap::Parser;
use surgechain::cli::Cli;
use surgechain::{log, Error};

/// True when the error chain contains a network/IO failure — Python printed
/// the --api-proxy hint for ConnectionError/timeout/OSError.
fn is_network_error(e: &Error) -> bool {
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        if s.downcast_ref::<reqwest::Error>().is_some()
            || s.downcast_ref::<std::io::Error>().is_some()
        {
            return true;
        }
        src = s.source();
    }
    false
}

fn main() {
    let cli = Cli::parse();
    let _ = log::init(log::Level::Info, None);
    match surgechain::commands::run(cli.command) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            log::error(&e);
            if is_network_error(&e) {
                log::info(
                    "  if api.mullvad.net is blocked, try --api-proxy http://127.0.0.1:6152 (Surge)",
                );
                log::info("  or --api-proxy socks5://<nm-user>:<nm-pass>@gate.nodemaven.com:1080");
            }
            std::process::exit(1);
        }
    }
}
