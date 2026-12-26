//! CLI entry point: parse, dispatch, map errors to exit codes. Library code
//! never exits the process (audit A13); this is the only place that does.

use clap::Parser;
use surgechain::cli::Cli;
use surgechain::log;

fn main() {
    let cli = Cli::parse();
    let _ = log::init(log::Level::Info, None);
    // A `sudo` run leaves root-owned state/plist/profile behind (field report
    // 2026-12-23); refuse before anything is written.
    surgechain::doctor::refuse_root();
    match surgechain::commands::run(cli.command) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            log::error(&e);
            if e.is_network() {
                log::info("");
                log::info("  api.mullvad.net is unreachable from this network. If your ISP");
                log::info("  blocks it (common where VPNs are filtered), give it a path:");
                log::info("");
                log::info(
                    "    --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'",
                );
                log::info("        through the same NodeMaven proxy the chain uses; or");
                log::info("    --api-proxy http://127.0.0.1:6152");
                log::info("        through Surge's HTTP proxy, if Surge is running; or");
                log::info("    export SURGECHAIN_API_PROXY=...   # same value for every command");
                log::info("");
                log::info("  `surgechain setup` already retries through NodeMaven by itself when");
                log::info("  --nm-user/--nm-pass are given and --api-proxy is not.");
            }
            std::process::exit(1);
        }
    }
}
