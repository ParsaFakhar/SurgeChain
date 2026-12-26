# STATE — Run 17

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 17, confirmed from git + checks)

- Run-16 notes were BEHIND the code: history is no longer one squashed
  commit. `wip:` commits d6efa88..d234c70 implemented slice 26 (code + tests);
  no `done:`/`untested:` commit exists, so the unchecked range was everything
  after 2f51e1b (Initial commit): src/mullvad/mod.rs, src/relay.rs,
  src/commands/mod.rs, tests/mullvad.rs. All read this run; implementation
  complete (send_text + GET-only body-timeout retry + relays_raw + verbatim
  cache + api_relays routes/fallback in setup AND relay + --relay-cache
  outside dry-run). Nothing half-finished.
- Checks on that unchecked code: build OK; 242 tests passed / 0 failed
  (235 baseline + 7 new); clippy clean; `cargo fmt --check` FAILED on 3 long
  lines in the new code — fixed with `cargo fmt` (2a6eaf9), all four checks
  then green. Slice 26 → DONE.
- Fresh sandbox: rustup stable 1.101.0 + clippy + rustfmt from the network.
- LAST_RUN.md was REPLACED by the user (70d60d3, 3fa031c) with two notes:
  1. The user builds the binary on macOS himself — do NOT build a Linux
     binary as the deliverable. Slice 29 = docs + exact pull/build/install/
     run commands in the chat reply, no binary hand-off.
  2. The earlier am.i.mullvad.net trouble "might be related to DNS resolver
     on macOS" — UNVERIFIED hypothesis. Facts: the observed NodeMaven API
     failure was a body-read timeout, not DNS; the NodeMaven route resolves
     remotely (socks5h) so macOS DNS cannot affect it; the DIRECT route and
     `curl` hints do use the macOS resolver. → slice 28 (opt-in fallback)
     and slice 29 (TEST_PLAN macOS DNS diagnostics: `scutil --dns`,
     `dscacheutil -q host -a name api.mullvad.net`, RUNBOOK note).
- Run-16 confirmed root causes still stand (SOURCES.md): pgrep -f matches
  the root Mullvad daemon that survives GUI quit (slice 27); relay list is
  753 KB / 563 relays (slice 26, now fixed); user's cached no-osl-wg-103
  (141.98.253.165) still active. LWO/QUIC are app-side features — out of
  scope, our shim is UDP-over-TCP.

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
28. IN PROGRESS — opt-in `--dns-fallback` (setup): [General] dns-server becomes
    "10.64.0.1, system" (Surge supports `system`; queries ALL servers
    concurrently, first valid answer wins — so opt-in, not default: ISP sees
    the proxy hostname and a poisoned NXDOMAIN could win). Persisted in
    state.json (serde default false) so rotate/relay keep it; [WireGuard
    mullvad] dns-server unchanged. Files: src/cli.rs, src/state.rs,
    src/surge/mod.rs, src/commands/mod.rs, tests/surge.rs, tests/state.rs.
29. TODO — final write-up: CHANGELOG run-16/17, RUNBOOK (DNS bootstrap order,
    hostile-network playbook, LWO/Shadowsocks note, use `install` not `cp`,
    macOS resolver note per LAST_RUN), TEST_PLAN macOS steps F–H (incl. DNS
    diagnostics: scutil --dns, dscacheutil), SOURCES.md new rows, FINAL.md
    rewrite, exact pull/build/install/run commands in the chat reply
    (credential placeholders; user said creds are mock). NO binary
    deliverable: the user builds on macOS himself (LAST_RUN demand).

## NEXT ACTION

Implement slice 28 (marked IN PROGRESS; files listed there): --dns-fallback
flag → State (serde default false) → ProfileParams → [General] dns-server
", system" (WireGuard section unchanged) + tests.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 17: all green after slices 26+27 (243 tests). The only failure found at
session start was `cargo fmt --check` (3 long lines, new code).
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