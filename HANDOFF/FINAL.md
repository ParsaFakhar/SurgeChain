# FINAL — SurgeChain 2.3.0, runs 24–25 (2026-12-29, completed in run 26)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Runs 24–25 (this final phase; detail in CHANGELOG.md "Run 24–25"):

- Slice 37 — run-24 session audit: the unchecked range was the user's
  LAST_RUN rewrite only; baseline 288/0 green. The 2026-12-28 transcript
  ("still the same old issue") was traced to TWO root causes (below):
  an older `surgechain` earlier on PATH, and a hijacked DNS answer.
- Slice 38 — `install` defeats PATH shadowing: `install::first_on_path[_in]`
  finds the FIRST executable `surgechain` on PATH — the copy the shell
  actually runs. When it shadows the chosen destination, its directory is
  writable (regular file, not a symlink) and no explicit `--dir` was given,
  install OVERWRITES that winning copy atomically and repoints the
  LaunchAgent → plain `surgechain` runs the new build with zero manual
  steps. Otherwise it warns loudly with the exact `rm` / PATH fix and
  prints the full destination path. `doctor inspect()` prints a shadow
  note at the TOP (fires even with no plist) naming the winning copy when
  it differs from both this binary and the agent's; `verify
  stale_warning()` names the PATH winner and, when the agent's copy is
  NEWER, advises `<agent> install` instead of a downgrading `doctor --fix`.
  RUNBOOK §11f. Tests 288 → 293 (+5).
- Slice 39 — reserved-answer hijack verdict: `net::health::is_reserved`
  covers the ranges a PUBLIC API name can never legitimately resolve to
  (RFC1918, loopback, link-local, CGNAT 100.64/10, 0/8, broadcast,
  TEST-NET; v6 ULA, link-local, loopback, unspecified, 2001:db8::/32).
  `Resolved::summary` flags such an answer `!! RESERVED/PRIVATE — a
  hijacked answer, not the real host`; `verdict()` returns `PoisonedDns`
  for an ALL-reserved system answer with dead TCP **even without a trusted
  DoH view** (mixed reserved+public stays `IpBlocked`; `Works` still wins
  first). `deep_probe` prints the hijack explanation + next steps
  (`grep -i mullvad /etc/hosts`, router/ISP resolver; NodeMaven socks5h
  resolves remotely and bypasses the hijack) before any probe result.
  RUNBOOK §10e. Toolchain note: `Ipv4Addr::is_shared` is still unstable on
  stable 1.101.0 (E0658) — CGNAT is checked manually on the octets.
  Tests 293 → 296 (+3). Sandbox-proven: hosts-poisoning to the field IP
  10.10.34.36 → flagged DNS line + hijack lines + verdict POISONED DNS
  (trusted 45.83.223.193 probed 206); honest answer → no flag, Works.
- Audit (runs 24–25, LAST_RUN demand): the "device-in-use check is faulty"
  claim is NOT reproducible in current code — the device list is a LIVE
  `mv.devices()` GET; with 0 of 5 slots registered setup creates directly
  (no reuse, no evict); `keep` (state.json device_id) only PROTECTS against
  auto-evict and never assumes a device exists; `--reuse-device` is
  validated against the live list and falls back to create with a warning.
  The transcript behavior was the old PATH-shadowing binary's. TEST_PLAN K
  re-checks it against the live API.
- Slice 40 — this write-up: RUNBOOK §10e reserved-answer paragraph + §11f
  PATH-shadow note; TEST_PLAN step K; CHANGELOG runs 24–25; SOURCES rows;
  FINAL.md; STATE. (The run-25 session was cut off after SOURCES; run 26
  audited the landed docs, re-ran the checks and finished the slice.)
- Tests: 288 → 293 (38) → 296 (39). Run-26 checks on Linux (stable
  1.101.0), re-run on the final tree with no code changes: release build
  OK, **296 passed / 0 failed**, clippy `-D warnings` clean, rustfmt clean.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the
  exact pull/build/install/run commands are in the final chat reply.

Earlier runs (detail in CHANGELOG.md and git): Rust port with security
fixes (2.0.0); saved config + NodeMaven auth fix (2.1.0); API reachability
layers (2.1.1); bridge wait/stop fixes (2.1.4); deployment self-check +
`doctor --fix` (2.2.0); `install` (PATH + agent repoint) + verify/setup
self-heal (2.3.0); setup-FAILURE-path and relay self-heal (run 15);
hostile-network API robustness + honest GUI detection + opt-in
`--dns-fallback` (runs 16–18, slices 26–28); connect_timeout + GET
send-phase retry + `probe_api`, `doctor --network` deep probe with
verdicts, shim late-bind poll, device-slot auto-evict (runs 20–23,
slices 30–36).

## Root causes of the field issues

2026-12-28 transcript, "still the same old issue" (runs 24–25):

1. **PATH shadowing.** The user's checkout WAS current (the build printed
   slice-34 lines), but plain `surgechain` ran an OLDER copy earlier on
   PATH (`~/bin` before the install destination). None of the run-20–23
   fixes (connect_timeout, send retry, deep probe, auto-evict) ever
   executed in their doctor/setup/verify — every "fixed" command still
   showed 75 s timeouts and old wording. Fixed by slice 38 (install
   overwrites the winning copy automatically). CONFIRMED from transcript
   + code; live proof TEST_PLAN K.
2. **Hijacked DNS answer.** The system resolver answered
   `api.mullvad.net` with **10.10.34.36** — an RFC1918 private address. A
   public API name can never legitimately live there: this is an
   `/etc/hosts` entry or a poisoned resolver, NOT an IP block. The real
   answer is 45.83.223.193 (one A, TTL 60, no AAAA — three views agree,
   run-20 research). Connecting to the private IP blackholes (~75 s →
   os error 60 on macOS). Slice 39 makes doctor say so decisively, even
   when the trusted DoH view is unavailable. CONFIRMED reserved-range
   logic + sandbox rehearsal; WHICH hijack source (hosts vs router/ISP)
   hits the Mac is UNVERIFIED until TEST_PLAN K.
3. **"No device/slot out of 5 is registered … the check is faulty"**
   (LAST_RUN): audited, NOT reproducible in current code (see Changelog).
   The old binary's behavior; the live re-check is TEST_PLAN K step 3.
4. **NodeMaven-route timeouts / bridge.log refusals** to
   141.98.253.165:443/80/5001 in the transcript: produced by the OLD
   binary. Whether the CURRENT code's 753 KB relay fetch through NodeMaven
   (socks5h, remote resolution — bypasses the hijacked resolver) succeeds
   on that network, and whether the relay's TCP ports answer, are the
   open live measurements (TEST_PLAN K step 4; RUNBOOK §10b if blocked).
5. **"Credentials are fake, auto-replaced with mock data during push"**
   (LAST_RUN): user statement, UNVERIFIED here. The NodeMaven password
   string still looks real; rotation + history purge remain user actions
   (below). Agent files/replies use placeholders only.

Earlier transcripts (runs 13–23, re-audited): service self-heal on failure
paths, PATH/`install`, stale deployed binary (`cp` over a running signed
binary → SIGKILL; use `install`), 753 KB relay-list body timeout (90 s +
retry + cache), `pgrep -f` matching the root daemon (now `pgrep -x`),
CONNECT-phase timeouts (10 s budget), SEND-phase GET retry, deep-probe
verdicts, shim late-bind race, full-device-account auto-evict. All
CONFIRMED in code + Linux tests; macOS proof in TEST_PLAN A–J.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above; 296 tests / clippy / fmt on Linux
  1.101.0 (run 26, final tree, no code changes since slice 39); the
  reserved-range table and the no-trusted-view PoisonedDns guard (unit
  tests + live hosts-poisoning rehearsal); `first_on_path` picks the
  earliest executable copy (unit + integration tests); the device-check
  audit (live GET, keep-only-protects, reuse validated — read in code);
  relay-list size/ports/features and the Range/206 probe (live, run 20);
  one-A/no-AAAA/TTL-60 for api.mullvad.net (three views, run 20).
- PROBABLE: every launchctl interaction on real macOS; the install
  PATH-shadow override on the user's real PATH layout (tests use fake
  layouts); the reserved-answer verdict against the user's REAL hijacked
  resolver (the sandbox rehearsal used /etc/hosts, not a poisoning ISP);
  `pgrep -x` against the real Mullvad app; Surge's concurrent-DNS
  semantics live.
- UNVERIFIED: the current code's NodeMaven relay fetch + verify handshake
  on the user's network (the transcript's timeouts were the old binary's);
  the empty-account registration against the live API; which hijack source
  (hosts vs router/ISP resolver) is active there; the live auto-evict
  DELETE/POST sequence (J); real hostile-network throughput; Surge
  activation on the user's Mac; the "credentials are auto-mocked on push"
  claim.

## Problems found, still open

- SECURITY (user action required): credentials remain in git HISTORY of
  this PUBLIC repo. The 2026-12-25 transcript's creds were mock per the
  user; the 2026-12-26 one (commit 35ca652) has no such statement and the
  values look REAL — treat the Mullvad account number and NodeMaven
  password in it as EXPOSED: rotate both, then purge history with
  `git filter-repo`/BFG (the protocol forbids the agent rewriting history).
  The 2026-12-28 LAST_RUN repeats "credentials are fake" — unverified; the
  safe action is still rotate + purge. Agent files/replies use
  placeholders only.
- The hijack itself is NOT fixed by the code: slice 39 only names it. The
  user must remove the `/etc/hosts` entry or accept that the local
  resolver poisons the name and rely on the NodeMaven route (socks5h
  resolves remotely). `--dns-fallback` stays opt-in (ISP sees queries; a
  poisoned NXDOMAIN could win).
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
  the profile.
- Process lesson (fourth cut-off): the run-25 session died mid-slice-40
  (after SOURCES, before FINAL). Because every landed step was committed
  and pushed, run 26 lost nothing — the audit range was exactly the five
  wip doc commits plus the user's LAST_RUN paste update. Chat-claimed
  edits are still not work until pushed (run 22's loss remains the
  counter-example).

## Sources

HANDOFF/SOURCES.md: NodeMaven SDK + auth docs, tcp(7)/tcp_wmem, rustup,
launchctl/launchd.plist, Mullvad postinstall + issue #4215 + restrictive-
locations help, Surge DNS manual, live relay-list + DNS/DoH/Range
measurements, macOS SYN-timeout article + canboat errno, vendored
reqwest/hyper-util reading, reqwest error-text measurement, dscacheutil(1),
field transcripts, run-19/23/25/26 audits, LAST_RUN 47a77d3 (auto-evict
design) + a1023e7/fcaf70a (run-25 claims + cut-off paste), `is_shared`
E0658 on stable 1.101.0, the live hijack rehearsal (10.10.34.36 →
POISONED DNS; honest → Works).

## Everything still untested

HANDOFF/TEST_PLAN.md A–K: A setup-failure self-heal on real launchd, B
relay install/restart with a live API, C install/PATH on the Mac, D the
full suite on macOS (expect 296), E live chain smoke, F macOS DNS
diagnostics, G --dns-fallback live in Surge, H real GUI-vs-daemon + cache
fallback, I the deep probe on the user's network (verdict + 10 s budget +
late-bind line + optional hosts-poisoning rehearsal), J the live auto-evict
DELETE/POST sequence and its variants, K the run-24/25 fixes on the Mac
(install PATH-shadow override + `command -v` check, reserved-answer
verdict on the REAL hijacked resolver + /etc/hosts check, empty-account
registration, live NodeMaven relay fetch + verify handshake + bridge.log).
Real hostile-network filtering and throughput are measurable only on the
user's network.

## Deliverable

Per LAST_RUN.md: no binary — the user builds on macOS himself. `main`
builds clean (Linux-verified; macOS steps in TEST_PLAN C/D); the exact
pull/build/install/run commands with credential placeholders are in the
final chat reply.
