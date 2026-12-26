# STATE — Run 18

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 18, confirmed from git + checks)

- Last `done:` was 6811e28 (slice 27). Unchecked range 6811e28..HEAD = the
  slice-28 wip commits (7283f9f code, 5ba573e tests, 702ab6c + a1b6eed
  rustfmt) plus the user's LAST_RUN note (4c02ee6). Read every diff:
  src/cli.rs, src/state.rs, src/surge/mod.rs, src/commands/mod.rs,
  tests/state.rs, tests/surge.rs. Slice-28 CORE is complete, nothing
  half-finished: --dns-fallback (SetupArgs) -> State.dns_fallback (serde
  default false) -> ProfileParams -> [General] dns-server ", system";
  [WireGuard mullvad] stays tunnel-only; rotate/relay keep it via
  params_from_state.
- Checks on that unchecked code (fresh rustup stable 1.101.0 + clippy +
  rustfmt): build OK; 245 tests passed / 0 failed; clippy -D warnings clean;
  cargo fmt --check clean. Dry-run smoke: with the flag [General] gets
  "10.64.0.1, system" and the WG section stays "10.64.0.1"; default off
  renders no ", system"; --dry-run writes no state.json. Core verified.
- GAP (previous run flagged it, verified here): dns_fallback was NOT in the
  saved config (src/config.rs), unlike install_service, so a user who saves
  flags via `config init` and runs bare `setup` could not enable it
  persistently. CLOSED this run: config parity added (mirrors
  install_service, opt-in default OFF) -> slice 28 DONE.
- LAST_RUN.md demands unchanged: (1) user builds on macOS, NO Linux binary
  hand-off -> slice 29 (docs + exact commands in the reply); (2) the
  am.i.mullvad.net trouble "might be macOS DNS" = UNVERIFIED hypothesis.
  Facts: the observed NodeMaven API failure was a body-read timeout, not
  DNS; the NodeMaven route resolves remotely (socks5h) so macOS DNS cannot
  affect it; the DIRECT route and `curl` hints do use the macOS resolver.
  -> slice 28 (opt-in fallback) + slice 29 (TEST_PLAN macOS DNS diagnostics:
  scutil --dns, dscacheutil -q host -a name api.mullvad.net; RUNBOOK note).
- Confirmed root causes still stand (SOURCES.md): pgrep -f matched the root
  Mullvad daemon that survives GUI quit (fixed slice 27, pgrep -x); relay
  list 753 KB / 563 relays (fixed slice 26); user's cached no-osl-wg-103
  (141.98.253.165) still active. LWO/QUIC are app-side — out of scope, our
  shim is UDP-over-TCP.

## Slices

1–25. DONE per runs 1–15 (audited above; do not redo).
26. DONE (run 17; implemented in run-16 wip commits, audited + fmt-fixed +
    all checks green here: 242 tests) — hostile-network API robustness:
    90 s relay-list GET timeout; GET-only body-timeout retry (writes never
    retried); verbatim relay cache <state-dir>/relays.json on every
    successful fetch; cache fallback (warn + age) in setup AND relay;
    --relay-cache usable outside --dry-run.
27. DONE (run 17; 243 tests green, clippy/fmt clean) — GUI detection fix:
    `pgrep -x "Mullvad VPN"` (exact name, Mullvad installer's discriminator);
    daemon detected separately (`pgrep -x mullvad-daemon`); api_path_hint and
    doctor --network honest when only the daemon runs; Linux regression test
    (fake daemon in a "Mullvad VPN.app" path + fake GUI) passes. Real-Mullvad
    behavior still macOS-only (TEST_PLAN).
28. DONE (run 18; 247 tests green, clippy/fmt clean, dry-run + config-init
    smoke) — opt-in `--dns-fallback`: [General] dns-server becomes
    "10.64.0.1, system" (Surge queries ALL servers concurrently, first valid
    answer wins — opt-in, not default: ISP sees the proxy hostname and a
    poisoned NXDOMAIN could win). Persisted in state.json (serde default
    false) so rotate/relay keep it; [WireGuard mullvad] stays tunnel-only.
    Config parity too (mirrors install_service, but opt-in so default OFF):
    Config.dns_fallback Option<bool> + `config init --dns-fallback` /
    --no-dns-fallback + apply_config OR-merge + describe; a remembered value
    reaches a bare `setup`. Files: src/cli.rs, src/state.rs, src/config.rs,
    src/surge/mod.rs, src/commands/mod.rs, tests/surge.rs, tests/state.rs,
    tests/setup_dry_run.rs.
29. IN PROGRESS — final write-up (last slice). Files: CHANGELOG.md (root),
    RUNBOOK.md (root), HANDOFF/TEST_PLAN.md, HANDOFF/SOURCES.md,
    HANDOFF/FINAL.md. Content: CHANGELOG run-16/17/18; RUNBOOK (DNS bootstrap
    order, hostile-network playbook, LWO/Shadowsocks note, use `install` not
    `cp`, macOS resolver note per LAST_RUN, when to use --dns-fallback);
    TEST_PLAN macOS steps F–H (incl. DNS diagnostics: scutil --dns,
    dscacheutil); SOURCES.md new rows; FINAL.md rewrite; exact
    pull/build/install/run commands in the chat reply (credential
    placeholders; user said creds are mock). NO binary deliverable: the user
    builds on macOS himself (LAST_RUN demand). End PROJECT COMPLETE.

## NEXT ACTION

Slice 29 (final write-up, last slice): CHANGELOG run-16/17/18; RUNBOOK (DNS
bootstrap order, hostile-network playbook, LWO/Shadowsocks note, use
`install` not `cp`, macOS resolver note per LAST_RUN, --dns-fallback when to
use); TEST_PLAN macOS steps F–H incl. DNS diagnostics (scutil --dns,
dscacheutil -q host -a name api.mullvad.net); SOURCES.md new rows; FINAL.md
rewrite; exact pull/build/install/run commands in the chat reply (credential
placeholders). NO binary deliverable (user builds on macOS). End PROJECT
COMPLETE.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 18: all four checks green after slice 28 (247 tests, clippy/fmt clean);
no failure found at session start. Dry-run smoke of --dns-fallback on/off
AND the config init/show/bare-setup workflow passed.
macOS-only behavior (launchd, pgrep against real Mullvad, Surge, live
filtering) cannot run here; steps in HANDOFF/TEST_PLAN.md.

## Notes

- LAST_RUN.md (current, user-replaced) demands → slices: (1) build on macOS,
  no Linux binary hand-off → 29 (deliverable is docs + commands; the Linux
  build here is only for tests); (2) macOS DNS-resolver suspicion for
  am.i.mullvad.net → 28 + 29 (diagnostics + RUNBOOK; hypothesis unverified,
  the observed failure was a body timeout and the NodeMaven route does not
  use macOS DNS at all).
- Previous LAST_RUN (2026-12-25 transcript, now replaced; findings preserved
  in SOURCES.md) demands → slices: (1) hostile country, LWO/Shadowsocks/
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