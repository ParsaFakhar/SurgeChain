# STATE — Run 16

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 16, confirmed from git + checks)

- History is ONE squashed commit (2f51e1b "Initial commit") containing the
  run-15 tree. No `wip:`/`done:` commits exist, so there is no unchecked
  range; the whole tree is the baseline. Nothing outside HANDOFF/ changed
  since run 15's checked state.
- Fresh sandbox: rustup stable 1.101.0 + clippy + rustfmt installed from the
  network. Kernel tcp_wmem max = 4 MB (same as run 15).
- Baseline BEFORE any code change this run: release build OK;
  `cargo test --release` 235 passed / 0 failed; clippy `-D warnings` clean;
  `cargo fmt --check` clean. Run-15 notes match the code.
- LAST_RUN.md is NEW (transcript 2026-12-25T23:14Z, user's Mac, app QUIT,
  mock credentials). Run-15 fixes VERIFIED WORKING in it: install put
  `surgechain` on PATH, verify/setup self-healed the shim twice
  ("nothing is bound to udp/51820 - restarting the agent" → listening).
- New field failures confirmed in code:
  1. `api_path_hint` said "the Mullvad app is running" while the GUI was
     quit. Root cause CONFIRMED: `mullvad_app_running()` uses
     `pgrep -f "Mullvad VPN.app"`; Mullvad's root LaunchDaemon runs
     `<install>/Mullvad VPN.app/Contents/Resources/mullvad-daemon -vv`
     (KeepAlive, survives GUI quit — Mullvad installer postinstall script +
     issue #4215, SOURCES.md). The daemon's argv matches the pattern.
     Mullvad's own installer kills the GUI with `pkill -x "Mullvad VPN"`.
  2. Via NodeMaven the relay fetch died with "error decoding response body:
     operation timed out": live /app/v1/relays is 753 KB / 563 relays
     (measured here, 2 s direct); reqwest's 30 s TOTAL timeout is too short
     over a slow residential SOCKS proxy, and body-read timeouts are not
     retried (only connect errors are). Small auth requests would pass.
  3. No relay cache: every setup/relay re-downloads the full list; a filtered
     API blocks relay switching entirely even though relays change rarely.
- User's cached relay no-osl-wg-103 (141.98.253.165) is STILL active with the
  same IP in the live list — state.json is valid; the earlier RST/timeouts
  were transient (shim later logged "TCP up").
- Live API now exposes `features.lwo`/`lwo_v2`/`quic` per relay (the LWO the
  user mentioned) — app-side obfuscations; our shim is UDP-over-TCP, which
  the relay accepted on 443. Not implementing LWO/QUIC (out of scope).

## Slices

1–25. DONE per runs 1–15 (audited above; do not redo).
26. IN PROGRESS — hostile-network API robustness: 90 s per-request timeout for the
    relay-list GET (reqwest RequestBuilder::timeout override); one retry on
    body-read timeout for GET only (never POST/PUT/DELETE — a retried device
    create could double-register); cache the raw relay JSON to
    <state-dir>/relays.json on every successful fetch; on all-routes network
    failure fall back to the cache (warn + age) in setup AND relay;
    --relay-cache usable outside --dry-run. Files: src/mullvad/mod.rs,
    src/commands/mod.rs, src/state.rs or src/relay.rs (cache helpers),
    tests/mullvad.rs + new cache tests.
27. TODO — GUI detection fix: `pgrep -x "Mullvad VPN"` (exact process name,
    same discriminator Mullvad's installer uses); daemon no longer matches;
    hint text honest when only the daemon runs. Linux-only regression test
    spawning a fake daemon inside a "Mullvad VPN.app" path + a fake GUI.
    Files: src/commands/mod.rs (+ its tests module).
28. TODO — opt-in `--dns-fallback` (setup): [General] dns-server becomes
    "10.64.0.1, system" (Surge supports `system`; queries ALL servers
    concurrently, first valid answer wins — so opt-in, not default: ISP sees
    the proxy hostname and a poisoned NXDOMAIN could win). Persisted in
    state.json (serde default false) so rotate/relay keep it; [WireGuard
    mullvad] dns-server unchanged. Files: src/cli.rs, src/state.rs,
    src/surge/mod.rs, src/commands/mod.rs, tests/surge.rs, tests/state.rs.
29. TODO — final write-up: CHANGELOG run-16, RUNBOOK (DNS bootstrap order,
    hostile-network playbook, LWO/Shadowsocks note, use `install` not `cp`),
    TEST_PLAN macOS steps F–H, SOURCES.md new rows, FINAL.md rewrite, exact
    pull/build/install/run commands in the chat reply (credential
    placeholders; user said creds are mock).

## NEXT ACTION

Implementing slice 26 (marked IN PROGRESS; files listed there): mullvad
send_text refactor + relays_raw + cache helpers + setup/relay fallbacks.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 16 baseline: all green BEFORE any code change (235 tests). macOS-only
behavior (launchd, pgrep against real Mullvad, Surge, live filtering) cannot
run here; steps in HANDOFF/TEST_PLAN.md.

## Notes

- LAST_RUN.md demands → slices: (1) hostile country, LWO/Shadowsocks/
  UDP-over-TCP → 26 (make the API path survive filtering; shim already is
  UDP-over-TCP) + 29 docs; (2) DNS/resolver suspicion → 26 (NodeMaven route
  already resolves remotely via socks5h — the observed NodeMaven failure was
  a body timeout, NOT DNS) + 28 (opt-in bootstrap fallback) + 29 docs;
  (3) app was QUIT yet hint said "running" → 27; (4) credentials are mock →
  no secret handling needed, placeholders in the final command.
- The `~/bin/surgechain --version` → "killed" in the transcript was the
  user's manual `cp` over the RUNNING deployed binary (non-atomic overwrite
  invalidates the code signature). `install`/deploy already copy atomically
  (write_atomic, deploy.rs:778) — no code fix; document "use install, not cp".
- Design decision: relay-cache fallback lets setup proceed to registration
  (small requests) when only the big relay download fails; if registration
  also fails, run-15 self-heal + hints still apply. Cache is public data
  (0644 inside the 0700 state dir), written atomically.
- Security, still open (user action): credentials in git HISTORY of this
  PUBLIC repo (pre-squash commits). Protocol forbids history rewrite; rotate
  + purge with git filter-repo/BFG. LAST_RUN.md's new creds are mock per user.
- Research recorded once in SOURCES.md: Surge DNS manual (overview +
  dns-server), Mullvad postinstall script, issue #4215, live relay-list
  measurement (753 KB, port_ranges, features).