# FINAL — SurgeChain 2.3.0, run 19 (2026-12-26)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Runs 16–19 (this final phase; detail in CHANGELOG.md "Run 16–18"):

- Slice 26 — hostile-network API robustness: the relay-list GET gets a 90 s
  timeout and ONE retry on a body-read timeout (writes/POSTs are never
  retried); every successful fetch is cached verbatim at
  `<state-dir>/relays.json` (atomic, 0644 inside the 0700 dir); when every
  API route fails, `setup` AND `relay` fall back to that cache (warning +
  age); `--relay-cache` works outside `--dry-run` too; `load_cache` rejects
  a relay-less cache.
- Slice 27 — honest GUI detection: `pgrep -x "Mullvad VPN"` (the Mullvad
  installer's own discriminator) instead of `pgrep -f`, which matched the
  root `mullvad-daemon` that survives quitting the GUI; the daemon is
  detected separately (`pgrep -x mullvad-daemon`); `api_path_hint` and
  `doctor --network` give daemon-only hints when only the daemon runs;
  Linux regression test (fake daemon in a "Mullvad VPN.app" path + fake GUI).
- Slice 28 — opt-in `setup --dns-fallback`: `[General] dns-server` becomes
  `10.64.0.1, system`; `[WireGuard mullvad]` stays tunnel-only. Persisted in
  state.json (serde default false) so `rotate`/`relay` keep it, AND in the
  saved config (`config init --dns-fallback` / `--no-dns-fallback`,
  `apply_config` OR-merge) so a bare `setup` keeps it. Default OFF
  everywhere: Surge queries ALL servers concurrently and the first valid
  answer wins, so `system` leaks queries to the ISP and a poisoned NXDOMAIN
  could win (RUNBOOK §11g).
- Slice 29 — final write-up: CHANGELOG run-16/18 section; RUNBOOK §10a
  (relay timeout/retry/cache), §10d (LWO/QUIC/Shadowsocks are app-side),
  §11e (never `cp` over the running binary — use `install`), §11g (macOS
  DNS / am.i.mullvad.net / --dns-fallback / bootstrap order); TEST_PLAN
  run-19 header + macOS steps F–H (the previous session's TEST_PLAN edits
  were claimed in chat but never committed — lost; repaired in run 19,
  706b61f); SOURCES.md rows; this FINAL.md.
- Tests: suite 235 → 247 (slice 26 +7, slice 27 +1, slice 28 +4). Run-19
  session-start re-verification on the unchecked tree: release build OK,
  247 passed / 0 failed, clippy `-D warnings` clean, rustfmt clean
  (Linux, stable 1.101.0). No code changed since `done: slice 28`.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the
  exact pull/build/install/run commands are in the final chat reply.

Earlier runs (detail in CHANGELOG.md): Rust port with security fixes
(2.0.0); saved config + NodeMaven auth fix (2.1.0); API reachability layers
(2.1.1); bridge wait/stop fixes (2.1.4); deployment self-check +
`doctor --fix` (2.2.0); `install` (PATH + agent repoint) and verify/setup
success-path self-heal (2.3.0); setup-FAILURE-path and relay self-heal
(run 15).

## Root causes of the field issues

2026-12-24 transcript (fixed in runs 13–15, re-audited since):

1. "the command didn't automatically check for service status": `setup`
   aborted on the filtered API BEFORE its service step. Run 13 healed the
   success paths; run 15 heals the failure path and `relay`. CONFIRMED in
   code + Linux tests; macOS proof is TEST_PLAN A/B.
2. "zsh: command not found: surgechain": `~/bin` was not on PATH.
   `install` copies the binary, adds one marked PATH block, repoints the
   agent. CONFIRMED in code + tests/install.rs; on-Mac proof is TEST_PLAN C.
3. "service restart doesn't work / rebuilt but nothing changed": launchd
   executes the DEPLOYED copy, not `target/release`; the `~/bin` copy was
   stale. `install`, `doctor --fix` and `ensure` sync it. CONFIRMED.

2026-12-25 transcript (fixed in runs 16–18):

4. Relay-list "operation timed out" through NodeMaven: the list is 753 KB /
   563 relays (measured live, SOURCES.md) and exceeds reqwest's 30 s TOTAL
   timeout over a residential SOCKS proxy. NOT DNS — the NodeMaven route
   resolves remotely (`socks5h`). Fixed by slice 26. CONFIRMED.
5. "the Mullvad app is running" hint with the GUI quit: `pgrep -f "Mullvad
   VPN.app"` matched the root `mullvad-daemon`, whose argv contains that
   path and which survives GUI quit by design (Mullvad postinstall script +
   issue #4215, SOURCES.md). Fixed by slice 27 (`pgrep -x`). CONFIRMED.
6. `~/bin/surgechain --version` → "Killed: 9": the user's manual `cp` over
   the RUNNING deployed binary invalidated its code signature (non-atomic
   overwrite). `install`/deploy copy atomically (write_atomic). No code fix
   needed; documented "use install, not cp" (RUNBOOK §11e). CONFIRMED from
   transcript + macOS code-signing semantics.
7. `am.i.mullvad.net` unreachable — the user's macOS-DNS hypothesis is
   UNVERIFIED. The observed NodeMaven failure was a body timeout (cause 4);
   only the DIRECT route and the `curl` hints use the macOS resolver.
   Diagnostics: TEST_PLAN F (`scutil --dns`, `dscacheutil -q host -a name`);
   opt-in bootstrap fallback: slice 28; explanation: RUNBOOK §11g.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above; 247 tests, clippy, fmt on Linux 1.101.0
  (run 19); relay-list size/ports/features (live fetch); daemon survival
  (Mullvad postinstall + developer statement); dscacheutil/scutil syntax
  (man page).
- PROBABLE: every launchctl interaction on real macOS (argv/plist are
  unit-tested, never executed against launchd here); `pgrep -x`
  discrimination against the real Mullvad app (Linux fakes only); Surge's
  concurrent-DNS semantics with `, system` live; the gateway accepting the
  folded e-mail login; the diagnostics' behavior on the user's Mac.
- UNVERIFIED: real ISP/DPI filtering behavior, throughput, Surge activation
  on the user's Mac, and the macOS-resolver hypothesis — TEST_PLAN A–H.

## Problems found, still open

- SECURITY (user action required): live credentials remain in git HISTORY
  (`9014e7c` and earlier) of this PUBLIC repo. The protocol forbids history
  rewrite, so the agent cannot purge them. Rotate the NodeMaven password
  (and treat the Mullvad account number as exposed), then purge with
  `git filter-repo`/BFG and force-push deliberately. LAST_RUN.md's new
  credentials are mock per the user.
- Design limit: one TCP connection multiplexes every WireGuard datagram —
  TCP head-of-line blocking makes latency spikes under load inherent;
  protocol-level shaping cannot be beaten by flags (RUNBOOK §10b).
- LWO/QUIC/Shadowsocks are the Mullvad APP's obfuscation; SurgeChain's shim
  is plain UDP-over-TCP to 443/80/5001 and does not speak them (RUNBOOK
  §10d). Use the app's obfuscation to bootstrap, then let the shim carry
  the chain.
- `setup` cannot self-heal a filtered API (device registration needs it).
  Recovery on the field Mac is `verify` with the existing state.json; the
  slice-26 cache fallback covers the case where only the big relay download
  fails. The cache never hides a failure: registration errors still exit 1.
- The Mullvad app must be QUIT (menubar, not just disconnected) before Surge
  activates the profile — two WireGuard clients cannot share the tunnel.
- `--dns-fallback` trade-off: the ISP sees the queries and a poisoned
  NXDOMAIN could win — opt-in only, never the default.

## Sources

HANDOFF/SOURCES.md: NodeMaven SDK + auth docs, tcp(7)/tcp_wmem measurement,
rustup, launchctl/launchd.plist, Mullvad postinstall script + issue #4215,
Surge DNS manual (overview + dns-server), live relay-list measurement
(753 KB, port_ranges, features), dscacheutil(1) man page, both field
transcripts, run-19 audit.

## Everything still untested

HANDOFF/TEST_PLAN.md A–H: A setup-failure self-heal on real launchd (incl.
booted-out and first-run variants), B relay install/restart with a live API,
C install/PATH on the Mac, D the full suite on macOS (expect 247), E live
chain smoke (verify/rotate/Surge/ipinfo), F macOS DNS diagnostics
(scutil/dscacheutil — the LAST_RUN hypothesis), G --dns-fallback render +
persistence live in Surge, H real-Mullvad GUI-vs-daemon detection + the
relay-cache fallback on real launchd. Real hostile-network filtering and
throughput are measurable only on the user's network.

## Deliverable

Per LAST_RUN.md: no binary — the user builds on macOS himself. `main`
builds clean (Linux-verified; macOS steps in TEST_PLAN C/D); the exact
pull/build/install/run commands with credential placeholders are in the
final chat reply.
