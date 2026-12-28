# FINAL — SurgeChain 2.3.0, run 23 (2026-12-29)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Runs 20–23 (this final phase; detail in CHANGELOG.md "Run 20–23"):

- Slice 30/31 — session audit + research (SOURCES.md): `api.mullvad.net` =
  ONE A record, TTL 60 s, NO AAAA (three views agree) → broken-IPv6 out for
  this host; the API honors `Range: bytes=0-0` → 206 + 1 byte; macOS
  blackholes a SYN ~75 s → `os error 60` (ETIMEDOUT); reqwest `is_timeout()`
  is TRUE for OS connect timeouts, so the old retry arm skipped them;
  Mullvad official: restrictive countries block by IP-list + DPI and the
  API itself may be blocked. Which mechanism hits the user's Mac stays
  UNVERIFIED until TEST_PLAN I runs there.
- Slice 32 — client fixes: `connect_timeout(10 s)` in `net::build` (a
  blackholed IP fails fast, the next address is tried); a GET's SEND-phase
  timeout is retried once (writes never); `Mullvad::probe_api` (Range
  bytes=0-0, no retry, non-2xx reported not errored) drives the
  `doctor --network` routes — seconds instead of a 90 s relay download.
- Slice 33 — `doctor --network` deep probe (`src/net/health.rs`): trusted
  DoH view (NodeMaven first, then direct), system-vs-trusted comparison,
  per-candidate TCP (IPv4/IPv6 labeled) + forced-IP HTTPS (`.resolve`,
  Range), phase classification (dns/connect/tls/headers/body), verdict:
  Works / PoisonedDns / IpBlocked / HttpBlocked(status) / Filtered(phase) /
  NoDns / Unknown. RUNBOOK §10e table. Sandbox-proven end to end: honest
  answer → Works; `/etc/hosts` poisoning → PoisonedDns with the trusted
  45.83.223.193 probed OK.
- Slice 34 — `report_shim` no longer sleeps 700 ms and checks ONCE:
  `poll_until` polls up to 5 s in 100 ms steps; "took N.N s to bind" when it
  waited ≥1 s; "NOT listening after 5 s" on failure. Fixes the transcript's
  "bridge did not stay up" → second-restart-succeeds race.
- Slice 36 — device-slot auto-evict (LAST_RUN demand, design pasted by the
  user into LAST_RUN.md @ 47a77d3): on a full 5-device account `setup`
  deletes the NEWEST device NOT used here (`keep` = state.json's device,
  matched by id or name; dated before undated, id tie-break), with a loud
  warning, then creates the new device. Reverses A7/A8's "never automatic"
  FOR SETUP ONLY. Guardrails: `--no-auto-evict` restores the refuse;
  explicit `--evict <id> --yes` wins; `RegisterOptions::default()` stays
  safe; create 400/409/429 never triggers a second eviction round.
  RUNBOOK §11h. Order re-verified: NodeMaven preflight → relay list →
  devices/me → reuse/evict → create → profile.
- Slice 35 — this write-up: RUNBOOK §10e/§11h, TEST_PLAN steps I/J,
  CHANGELOG runs 20–23, SOURCES rows, STATE.
- Tests: 247 → 255 (32) → 274 (33) → 278 (34) → 288 (36). Run-23 checks on
  Linux (stable 1.101.0): release build OK, **288 passed / 0 failed**,
  clippy `-D warnings` clean, rustfmt clean — re-run on the final tree.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the
  exact pull/build/install/run commands are in the final chat reply.

Earlier runs (detail in CHANGELOG.md and git): Rust port with security
fixes (2.0.0); saved config + NodeMaven auth fix (2.1.0); API reachability
layers (2.1.1); bridge wait/stop fixes (2.1.4); deployment self-check +
`doctor --fix` (2.2.0); `install` (PATH + agent repoint) + verify/setup
self-heal (2.3.0); setup-FAILURE-path and relay self-heal (run 15);
hostile-network API robustness + honest GUI detection + opt-in
`--dns-fallback` (runs 16–18, slices 26–28).

## Root causes of the field issues

2026-12-26 transcript (runs 20–23):

1. `tcp connect error: Operation timed out (os error 60)` on the direct
   route: a TCP CONNECT timeout to the resolved IP. macOS stalls ~75 s on
   a blackholed SYN; nothing set a connect budget. "Resolved, so DNS is
   fine" was the hidden false assumption — a poisoned answer also
   resolves. Fixed by slice 32 (10 s budget) and made diagnosable by
   slice 33 (verdict). Which mechanism (poisoning / IP-block / SNI-filter)
   hits this Mac: UNVERIFIED until TEST_PLAN I. CONFIRMED code-side.
2. NodeMaven retry "error sending request … operation timed out": a
   SEND-phase timeout, which `send_text` never retried (only body-read).
   Fixed by slice 32 (GET retried once; writes never). CONFIRMED.
3. Cache fallback could not fire: no `relays.json` on that Mac (state
   predates slice 26, no successful fetch since). Not a bug — the cache
   needs one successful fetch; documented. CONFIRMED from transcript.
4. `install` twice said "bridge did not stay up", then a second restart
   worked: `report_shim` checked the port ONCE after a fixed 700 ms — a
   check-too-early race. Fixed by slice 34 (5 s bounded poll). CONFIRMED
   in code; live proof TEST_PLAN I.
5. Full device account left nothing registered (LAST_RUN demand): setup
   refused to free a slot. Fixed by slice 36 (auto-evict newest non-keep,
   loud warning, opt-out). CONFIRMED against the fake API; live DELETE/POST
   proof TEST_PLAN J.

Earlier transcripts (runs 13–19, re-audited): service self-heal on failure
paths, PATH/`install`, stale deployed binary (`cp` over a running signed
binary → SIGKILL; use `install`), 753 KB relay-list body timeout (90 s +
retry + cache), `pgrep -f` matching the root daemon (now `pgrep -x`).
All CONFIRMED in code + Linux tests; macOS proof in TEST_PLAN A–H.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above; 288 tests / clippy / fmt on Linux
  1.101.0 (run 23, final tree); relay-list size/ports/features and the
  Range/206 probe (live); one-A/no-AAAA/TTL-60 for api.mullvad.net (three
  views); macOS ~75 s SYN ceiling (article + the field errno); reqwest
  error-text → phase mapping (local measurement); the deep-probe verdict
  logic (sandbox poisoning rehearsal).
- PROBABLE: every launchctl interaction on real macOS; `pgrep -x` against
  the real Mullvad app; Surge's concurrent-DNS semantics live; the
  created-stamp ordering of real Mullvad devices (ISO-8601 UTC strings —
  the API shape is parsed, the ranking is unit-tested, but real stamps
  have not been seen here).
- UNVERIFIED: which filtering mechanism hits the user's network (TEST_PLAN
  I decides), the live auto-evict DELETE/POST sequence (J), real
  hostile-network throughput, Surge activation on the user's Mac.

## Problems found, still open

- SECURITY (user action required): credentials remain in git HISTORY of
  this PUBLIC repo. The 2026-12-25 transcript's creds were mock per the
  user; the 2026-12-26 one (commit 35ca652) has no such statement and the
  values look REAL — treat the Mullvad account number and NodeMaven
  password in it as EXPOSED: rotate both, then purge history with
  `git filter-repo`/BFG (the protocol forbids the agent rewriting history).
  Agent files/replies use placeholders only.
- Auto-evict trade-off (slice 36): "newest not used here" can be a device
  another of the user's machines registered most recently. The warning
  names the victim; `--no-auto-evict` or `--evict <id> --yes` give control
  back. This is the user's demanded behavior, not a silent default.
- Design limit: one TCP connection multiplexes every WireGuard datagram —
  TCP head-of-line blocking makes latency spikes under load inherent;
  protocol-level shaping cannot be beaten by flags (RUNBOOK §10b).
- LWO/QUIC/Shadowsocks are the Mullvad APP's obfuscation; the shim is plain
  UDP-over-TCP to 443/80/5001 (RUNBOOK §10d).
- `setup` cannot self-heal a filtered API (registration needs it); the
  slice-26 cache covers only the big-download failure and never hides a
  registration error. The Mullvad app must be QUIT before Surge activates
  the profile. `--dns-fallback` stays opt-in (ISP sees queries; a poisoned
  NXDOMAIN could win).
- Process lesson (third occurrence): chat-claimed edits are not work until
  pushed. Run 22's auto-evict edits were lost; the user rescued the design
  by pasting it into LAST_RUN.md, and run 23 re-implemented it from git
  evidence.

## Sources

HANDOFF/SOURCES.md: NodeMaven SDK + auth docs, tcp(7)/tcp_wmem, rustup,
launchctl/launchd.plist, Mullvad postinstall + issue #4215 + restrictive-
locations help, Surge DNS manual, live relay-list + DNS/DoH/Range
measurements, macOS SYN-timeout article + canboat errno, vendored
reqwest/hyper-util reading, reqwest error-text measurement, dscacheutil(1),
field transcripts, run-19/23 audits, LAST_RUN 47a77d3 (auto-evict design).

## Everything still untested

HANDOFF/TEST_PLAN.md A–J: A setup-failure self-heal on real launchd, B
relay install/restart with a live API, C install/PATH on the Mac, D the
full suite on macOS (expect 288), E live chain smoke, F macOS DNS
diagnostics, G --dns-fallback live in Surge, H real GUI-vs-daemon + cache
fallback, I the deep probe on the user's network (verdict + 10 s budget +
late-bind line + optional hosts-poisoning rehearsal), J the live auto-evict
DELETE/POST sequence and its variants. Real hostile-network filtering and
throughput are measurable only on the user's network.

## Deliverable

Per LAST_RUN.md: no binary — the user builds on macOS himself. `main`
builds clean (Linux-verified; macOS steps in TEST_PLAN C/D); the exact
pull/build/install/run commands with credential placeholders are in the
final chat reply.
