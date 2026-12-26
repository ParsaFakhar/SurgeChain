# STATE — Run 19

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 19, confirmed from git + checks)

- Last `done:` was 9562969 (slice 28). Unchecked range 9562969..HEAD is
  DOCS-ONLY: 54c59c2 (STATE slice-29 IN PROGRESS), aeeaaf0 (CHANGELOG
  run 16–18), 8ea800f (RUNBOOK §10a/10d/11e/11g), dc5a243 (user LAST_RUN).
  Read every diff; spot-verified the claims against code: 90 s
  RELAY_LIST_TIMEOUT (src/mullvad/mod.rs:48) + GET-only body-timeout retry,
  pgrep_exact "Mullvad VPN" / "mullvad-daemon" (src/commands/mod.rs:1405),
  dns_fallback wired through cli/config/state/surge/commands + tests,
  relays.json cache (src/relay.rs). No code changed since slice 28.
- Checks (fresh rustup stable 1.101.0 + clippy + rustfmt): build OK;
  247 tests passed / 0 failed; clippy -D warnings clean; cargo fmt --check
  clean. Nothing in code to repair.
- HALF-FINISHED found: the previous session's chat claimed TEST_PLAN.md was
  edited (run-18 header + macOS steps F–H) but it was NEVER committed — the
  file is still at run 15 (235 tests, steps A–E) while CHANGELOG/RUNBOOK
  already reference F–H. Repairing it is the first task of slice 29.
- LAST_RUN.md (dc5a243) demands, same as run 18: (1) user builds on macOS,
  NO Linux binary hand-off -> slice 29 (docs + exact commands in the reply);
  (2) am.i.mullvad.net trouble "might be macOS DNS" = UNVERIFIED hypothesis
  (the observed NodeMaven failure was a body-read timeout, and that route
  resolves remotely via socks5h; only the DIRECT route and curl hints use
  the macOS resolver) -> slice 28 done + slice 29 diagnostics/docs.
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
29. IN PROGRESS — final write-up (last slice). CHANGELOG run-16/18 section
    (aeeaaf0) and RUNBOOK §10a/10d/11e/11g (8ea800f) are committed and were
    verified against code this run. REMAINING: HANDOFF/TEST_PLAN.md (run-19
    header, 247 tests; macOS steps F–H: F DNS diagnostics scutil --dns /
    dscacheutil -q host -a name api.mullvad.net, G --dns-fallback render +
    persistence, H real-Mullvad GUI/daemon detection + relay-cache
    fallback); HANDOFF/SOURCES.md new rows (dscacheutil/scutil man pages,
    run-19 audit); HANDOFF/FINAL.md rewrite (runs 16–19); exact
    pull/build/install/run commands in the chat reply (credential
    placeholders; user said creds are mock). NO binary deliverable: the user
    builds on macOS himself (LAST_RUN demand). End PROJECT COMPLETE.

## NEXT ACTION

Slice 29 remainder (newest "next:" = 8ea800f "next: TEST_PLAN"):
1. TEST_PLAN.md — run-19 header (247 tests) + macOS steps F–H (F: DNS
   diagnostics scutil --dns / dscacheutil -q host -a name api.mullvad.net /
   am.i.mullvad.net; G: --dns-fallback render + config/state persistence;
   H: real-Mullvad GUI-vs-daemon detection + relay-cache fallback).
2. SOURCES.md — dscacheutil(1)/scutil(8) row + run-19 audit row.
3. FINAL.md — rewrite for runs 16–19.
4. Exact pull/build/install/run commands in the chat reply (credential
   placeholders). NO binary deliverable (user builds on macOS). End
   PROJECT COMPLETE.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 19: all four checks green at session start on the unchecked tree
(247 tests / 0 failed, clippy/fmt clean); the range was docs-only, no code
repair needed. Run 18 also passed the --dns-fallback on/off dry-run smoke
AND the config init/show/bare-setup workflow.
macOS-only behavior (launchd, pgrep against real Mullvad, Surge, live
filtering) cannot run here; steps in HANDOFF/TEST_PLAN.md.

## Notes

- Run 19: the previous session's TEST_PLAN.md edits were LOST (claimed in
  chat, never committed/pushed) — git is the evidence, chat is not. The
  repair is slice 29 step 1. dscacheutil -q host -a name syntax confirmed
  from the dscacheutil(1) man page (recorded in SOURCES.md).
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