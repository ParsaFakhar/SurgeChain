# STATE — Run 24

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 24, confirmed from git + checks)

- Last `done:` = 2c94513 (slice 35, PROJECT COMPLETE run 23). Unchecked range
  2c94513..HEAD = ONLY ed5379b (user rewrote LAST_RUN.md, +271/-123). Only
  HANDOFF/ changed → nothing to repair. Reopened by the new field transcript
  (2026-12-28T19:14:50Z, user ZuanZuan, "still the same old issue").
- Baseline green BEFORE any code change: build OK, 288 tests / 0 failed,
  clippy -D warnings clean, fmt clean (stable 1.101.0). cc + pgrep present;
  rustup installed fresh; 8 GB RAM / 4 cores.
- CONFIRMED from the transcript data: system DNS answers api.mullvad.net →
  **10.10.34.36** (RFC1918 private). A public API name can never legitimately
  resolve there → hijacked/poisoned answer (or a hosts-file entry). The real
  answer is 45.83.223.193 (SOURCES, run 20). Connecting to 10.10.34.36
  blackholes → ~75 s → os error 60. This is the direct-route root cause.
- CONFIRMED from code: net::client ALWAYS sets CONNECT_TIMEOUT=10 s; doctor
  routes use probe_api (12 s, Range bytes=0-0, no retry); deep_probe prints a
  "deep probe:" section whenever api DNS resolves. The transcript's doctor
  shows a 75004 ms direct FULL GET, 90003 ms NodeMaven send timeout, 180411 ms
  body timeout with "retrying once", and NO deep-probe section → that output
  CANNOT come from the current code; it is pre-slice-32/33 behavior (runs
  17–20). Yet the same transcript's `install` prints "took 1.2 s to bind"
  (slice 34, run 22) → the freshly built ./target/release/surgechain IS
  current.
- PROBABLE (strong, two independent signals): plain `surgechain` after
  install resolves to an OLDER copy earlier on PATH (e.g. ~/bin/surgechain
  shadowing ~/.local/bin). install::pick_dir prefers the agent's dir /
  ~/.local/bin and NEVER checks which copy the shell actually finds; no
  shadow detection exists anywhere (grep confirmed). This explains the old
  doctor/setup/verify behavior AND verify's "the LaunchAgent runs a different
  build: ~/.local/bin/surgechain" (the old exe comparing itself to the agent's
  new copy) AND "still the same old issue" despite the fixes being built.
- UNVERIFIED here (macOS/live): whether the CURRENT code's relay fetch through
  NodeMaven succeeds on that network (the transcript timeouts are the OLD
  binary's); the verify handshake failure / bridge.log refusals+timeouts to
  141.98.253.165:443/80/5001 (relay TCP ports blocked, or the device gone).
  TEST_PLAN steps added in slice 40.
- LAST_RUN/TASK demands → slices: "pinpoint what went wrong / add debug" → 39
  (decisive private-answer hijack detection); "as little manual checks as
  possible, make it get running" → 38 (install defeats PATH shadowing
  automatically; doctor/verify explain it).

## Session-start audit (run 23, confirmed from git + checks)

- Last `done:` = 10daf19 (slice 34, 278 tests). Unchecked range 10daf19..HEAD
  = cc07d8f (STATE-only: slice 36 declared IN PROGRESS, NO code — `git show
  --stat` proves it) + 47a77d3 (user replaced LAST_RUN.md). Only HANDOFF/
  changed → nothing to repair.
- LAST_RUN.md quotes the cut-off session's edits to src/mullvad/mod.rs
  (RegisterOptions.auto_evict/keep, auto_evict_target, full-slot branch).
  CONFIRMED absent from the code (grep: no auto_evict anywhere in src/ or
  tests/). Those edits were chat-only and lost; slice 36 is
  declared-but-unimplemented. Implementing this run with that same design —
  the user pasted it into LAST_RUN, which settles the A7/A8 conflict in
  favor of auto-evict-by-default for `setup` with a `--no-auto-evict` opt-out.
- Order demand re-verified in code: NodeMaven preflight (commands/mod.rs
  ~450) → relay list (~483, before any device call) → register_device
  (devices → me → reuse → evict → create). A full account currently errors
  with nothing registered; slice 36 makes it free a slot and register.
- Baseline green BEFORE any code change: build OK, 278 tests / 0 failed,
  clippy -D warnings clean, fmt clean (stable 1.101.0). This sandbox already
  had cc + pgrep; rustup installed fresh. 8 GB RAM / 4 cores (no OOM caveat
  this run).

## Earlier audits (runs 20–22, compressed; details in SOURCES/FINAL/CHANGELOG)

- Run 22: unchecked range was HANDOFF-only (slice 33 declared, no code).
  Baseline 255/0 green. Sandbox needs `apt-get install -y procps` (pgrep) +
  `build-essential` (cc); 1 GB RAM → release builds can OOM silently, re-run
  or CARGO_BUILD_JOBS=1. New LAST_RUN demand → slice 36 (auto-evict).
- Run 21: unchecked range was a STATE-only slice-32 declaration (no code).
  Baseline 247/0 green. reqwest is the BLOCKING client (Cargo.toml
  "blocking"); connect_timeout/timeout are blocking ClientBuilder methods.
- Run 20: reopened by field failure 2026-12-26 (johanvillibert): direct
  api.mullvad.net TCP CONNECT timeout (os error 60), NodeMaven send-phase
  timeout (not retried then), no relays.json cache so fallback could not
  fire. Confirmed hidden assumptions: no connect_timeout; "resolved = DNS
  fine" is false (poisoned answers resolve); doctor never probed the resolved
  IPs; GET retry covered body-read only; no IPv4/IPv6 labeling. → slices
  31/32/33. SECURITY: that transcript's creds look real and are in PUBLIC
  history (35ca652); rotate + purge (user action).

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
29. DONE (run 19; final write-up, last slice) — CHANGELOG run-16/18
    (aeeaaf0) + RUNBOOK §10a/10d/11e/11g (8ea800f) verified against code;
    TEST_PLAN run-19 header (247 tests) + macOS steps F–H (706b61f, repairs
    the edits lost last session); SOURCES.md dscacheutil/scutil + audit rows
    (b3b10ab); FINAL.md rewritten for runs 16–19. Checks green this run:
    build OK, 247/0, clippy/fmt clean; no code changed since slice 28.
    NO binary deliverable (user builds on macOS); exact commands in the
    chat reply. PROJECT COMPLETE. (Reopened by run 20: new field failure.)
30. DONE (run 20) — session-start audit above; baseline 247/0 + clippy/fmt
    green; unchecked range was the user's LAST_RUN only.
31. DONE (run 20; all five topics researched once, recorded + labelled in
    SOURCES.md): api.mullvad.net = ONE A 45.83.223.193 TTL 60, NO AAAA
    (3 views agree) → broken-IPv6 OUT for this host; API honors Range
    (bytes=0-0 → 206, 1 byte) → cheap probe; Mullvad official help:
    restrictive countries block by IP-list + DPI, the API itself may be
    blocked; macOS blackholed SYN → ~75 s → os error 60 (ETIMEDOUT);
    reqwest is_timeout() TRUE for OS connect timeouts (current retry arm
    skips them), connect_timeout exists and hyper-util divides it by the
    address count; DoH JSON format confirmed live. Which mechanism hits
    the user's Mac stays UNVERIFIED until the deep probe (33) runs there.
32. DONE (run 21; 255 tests green (+8), clippy/fmt clean) — client fixes:
    net::build connect_timeout(10 s) via CONNECT_TIMEOUT (blackholed IP fails
    fast, next address tried; behavioral blackhole test uses a 400 ms budget);
    send_text retries a GET's SEND-phase timeout once (writes never retried on
    timeout); Mullvad::probe_api + ApiProbe (Range: bytes=0-0 → 206 + 1 byte,
    status/timing, no retry, non-2xx reported not errored); doctor --network
    routes use probe_api (seconds not 90 s; 2xx=working, block page flagged).
    Tests: net connect_timeout constant+blackhole; tests/mullvad.rs Stall::Send
    harness + range capture, GET send-timeout retried / POST not, probe_api
    Range/206/200/403/transport-no-retry. Files: src/net/mod.rs,
    src/mullvad/mod.rs, src/commands/mod.rs, tests/mullvad.rs.
33. DONE (run 22; 274 tests green (+19), clippy/fmt clean) — doctor --network
    deep probe. src/net/health.rs: DoH JSON parse (A/AAAA, Status, min TTL),
    doh_query/doh_url, Family split_by_family, Phase + phase_of (dns/connect/
    tls/headers/body/other), forced_ip_probe[_with] (reqwest .resolve, Range
    bytes=0-0, IPv4-only), AddrReport, answers_match, verdict() = Works /
    PoisonedDns / IpBlocked / HttpBlocked(s) / Filtered(phase) / NoDns /
    Unknown. src/commands/mod.rs: trusted_doh_view (NodeMaven socks5h first,
    then direct), per-candidate TCP 5 s + forced HTTPS 12 s lines, verdict
    text, print_network_layers returns the Resolved. tests/deep_probe.rs (7):
    TLS stall→Tls, closed port→Connect, plain-HTTP peer→Tls, no fake ok(),
    DoH 200/500 against a local server, phase labels. Live sandbox smoke:
    honest answer → Works; /etc/hosts poisoning to 10.255.255.1 → PoisonedDns
    with the trusted 45.83.223.193 probed OK.
34. DONE (run 22; 278 tests green (+4), clippy/fmt clean) — report_shim no
    longer sleeps 700 ms and checks ONCE: `service::poll_until(probe, 5 s,
    100 ms)` polls until the port answers or the budget is spent; the ok line
    adds "took N.N s to bind" when it waited ≥1 s; the failure line says
    "NOT listening after 5 s". src/service.rs only. Tests: late listener on
    the 3rd look, budget expiry, already-up returns at once, budget sanity.
35. DONE (run 23; final write-up, last slice) — RUNBOOK §10e
    (connect-timeout failure mode + deep-probe verdict table) + §11h
    (device slots / auto-evict guardrails); TEST_PLAN run-23 header (288)
    + steps I (macOS deep probe, hosts-poisoning rehearsal, late-bind) and
    J (live auto-evict + variants); CHANGELOG runs 20–23 section; SOURCES
    rows (LAST_RUN 47a77d3 design source, run-23 audit); FINAL.md rewritten
    for runs 20–23. Checks green on the final code tree: build OK, 288/0,
    clippy/fmt clean; docs-only commits after. NO binary deliverable (user
    builds on macOS); exact commands in the chat reply. PROJECT COMPLETE.
36. DONE (run 23; 288 tests green (+10), clippy/fmt clean) — device slots
    (LAST_RUN demand): when all 5 slots are full, setup frees one
    AUTOMATICALLY instead of stopping. auto_evict_target() picks the NEWEST
    device that is not the one state.json is using (keep, matched by id or
    name; dated before undated, id tie-break), register_device deletes it
    with a loud warning (no --yes needed for the auto path), then creates.
    `--evict <id> --yes` still wins; `--no-auto-evict` restores the A7/A8
    refuse; RegisterOptions::default() stays safe. Setup wires
    keep=state.json device_id. Order re-verified: NodeMaven preflight →
    relay list → devices/me → reuse/evict → create → profile. Files:
    src/mullvad/mod.rs, src/cli.rs, src/commands/mod.rs, tests/mullvad.rs.
    Live full-account behavior is macOS/live-API only (TEST_PLAN J).

37. DONE (run 24) — session-start audit above; baseline 288/0 + clippy/fmt
    green; unchecked range was the user's LAST_RUN rewrite only.
38. DONE (run 24; 293 tests green (+5), clippy/fmt clean) — install defeats
    PATH shadowing: install::first_on_path[_in] finds the FIRST executable
    `surgechain` on PATH (the copy the shell actually runs). In install::run,
    when that winner shadows the chosen dest and its dir is writable (regular
    file, not a symlink) and no explicit --dir was given, install THERE
    (atomic overwrite of the stale copy) and repoint the agent → plain
    `surgechain` runs the new build with zero manual steps; otherwise (explicit
    --dir, or not writable, or a symlink) warn loudly with the exact `rm` /
    PATH fix and print the full dest path in the next hint. doctor inspect():
    a shadow note at the TOP (fires even with no plist) naming the winning
    copy when it differs from both this binary and the agent's. verify
    stale_warning(): names the PATH winner and, when the agent's copy is
    NEWER, advises `<agent> install` instead of a downgrading doctor --fix.
    Files: src/install.rs, src/deploy.rs, tests/install.rs (2), tests/doctor.rs
    (1), install.rs unit tests (2).
39. IN PROGRESS (files: src/net/health.rs, src/commands/mod.rs, tests) —
    doctor --network flags a private/reserved system answer (the
    10.10.34.36 hijack): mark the DNS line, print the hijack explanation in
    deep_probe, and verdict PoisonedDns for an all-reserved answer with a dead
    connect EVEN without a trusted DoH view. Files: src/net/health.rs,
    src/commands/mod.rs, tests.
40. TODO — final write-up (last slice): RUNBOOK + TEST_PLAN (new-binary doctor
    verdict, PATH-shadow check, live NodeMaven fetch, handshake) + CHANGELOG
    runs 24 + SOURCES rows + FINAL.md + STATE; exact commands in the chat
    reply. NO binary deliverable (user builds on macOS).

## NEXT ACTION

Slice 39 (private/reserved DNS answer → decisive hijack verdict). Then 40
(final write-up). Outstanding user measurements: TEST_PLAN I/J (run 23) + the
new run-24 steps; credential rotation + history purge still open (user action).

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 24: baseline green at session start (288 tests / 0 failed, clippy/fmt
clean, stable 1.101.0); unchecked range was the user's LAST_RUN rewrite only.
cc + pgrep already present; only rustup needed installing. Slice 38 landed:
293 tests / 0 failed (+5), clippy/fmt clean.
Run 23: baseline green at session start (278 tests / 0 failed, clippy/fmt
clean, stable 1.101.0); unchecked range was HANDOFF-only (slice 36 declared,
no code). cc + pgrep already present; only rustup needed installing.
Run 22: baseline green at session start (255 tests / 0 failed, clippy/fmt
clean, stable 1.101.0); unchecked range was HANDOFF-only. Sandbox needs
`apt-get install -y procps` (pgrep) AND a C linker (`build-essential`), else
one Linux-only test fails and rustc has no `cc`. Run 21: baseline re-run green at session start (247 tests / 0 failed,
clippy/fmt clean, stable 1.101.0); unchecked range was a STATE-only slice-32
declaration (no code), nothing to repair. Slice 32 landed: 255 tests / 0
failed (+8), clippy/fmt clean. Run 20 re-ran the baseline green; run 19
verified the docs-only range; run 18 passed the --dns-fallback on/off dry-run
smoke AND the config init/show/bare-setup workflow.
macOS-only behavior (launchd, pgrep against real Mullvad, Surge, live
filtering) cannot run here; steps in HANDOFF/TEST_PLAN.md.

## Notes

- Run 24, root cause of "still the same old issue": the user's checkout IS
  current (the build prints slice-34 lines) but plain `surgechain` runs an
  OLDER copy earlier on PATH. The fixes (connect_timeout, send retry, deep
  probe, auto-evict) never executed in their doctor/setup/verify. Slice 38
  makes install overwrite the shadowing copy automatically. The direct-route
  failure itself is a hijacked DNS answer (10.10.34.36, private) — slice 39
  makes doctor say so decisively. The NodeMaven route resolves remotely
  (socks5h) so it bypasses the hijack; whether its 753 KB relay fetch succeeds
  on that network with the CURRENT code is the open live measurement.
- Run 24, security: the new transcript's account '1234567890123456' is an
  obvious placeholder; the user states creds are mock/auto-replaced on push
  (unverified). The NodeMaven password string still looks real — never copy
  it into agent files/replies; rotation + history purge remain user actions.
- Run 23: the A7/A8 "eviction is NEVER automatic" conflict is RESOLVED by the
  user's own LAST_RUN edit (47a77d3): it pastes the intended auto-evict code,
  so auto-evict-by-default for `setup` is the demanded behavior. Guardrails
  kept: the device state.json points at is NEVER auto-evicted (`keep`);
  explicit `--evict <id> --yes` still wins; `--no-auto-evict` restores the
  old refuse; the deletion is logged loudly with the device name/id.
  `RegisterOptions::default()` stays safe (auto_evict=false) so other callers
  and the A7/A8 regression tests keep their meaning.
- Run 23, lost-work pattern (third time): chat-claimed edits are not work
  until pushed. The run-22 session's mullvad/mod.rs edits existed only in the
  chat transcript; the user rescued them by pasting into LAST_RUN.md.
- Run 22, sandbox facts: 1 GB RAM — `cargo test --release` builds can die with
  a bare "error: could not compile `surgechain` (lib)" (rustc OOM, no message);
  re-run or use `CARGO_BUILD_JOBS=1`, it passes. Also needs
  `apt-get install -y build-essential procps` (cc + pgrep) before the first
  build. Verified end to end in the sandbox: honest answer → deep probe says
  Works; /etc/hosts api.mullvad.net → 10.255.255.1 → PoisonedDns, with the
  trusted 45.83.223.193 probed and answering 206 (restored /etc/hosts after).
- Run 22, design conflict / question for the user: LAST_RUN demands automatic
  eviction when the 5 Mullvad device slots are full, but audit A7/A8 (ruling
  in mullvad/mod.rs) says eviction is NEVER automatic — only `--evict <id>
  --yes`. Slice 36 has to pick: (a) auto-evict the OLDEST device (lowest
  created/owned hint) when full, opt out with `--no-auto-evict`; (b) keep
  manual and only improve the message. "the latest should automatically get
  kicked out" is ambiguous (newest created? newest unused?). Proposed default
  for slice 36: evict the most recently created NON-current device (the one a
  previous surgechain run left behind), log it loudly, keep `--no-auto-evict`.
  Do not implement until slice 33-35 are done. Also "make sure the order is
  right": setup checks NodeMaven creds BEFORE any device call (confirmed in
  the transcript order), but a full-account failure currently leaves nothing
  registered — verify in slice 36.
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
  + purge with git filter-repo/BFG. The OLD transcript's creds were mock per
  user; the NEW one (35ca652, 2026-12-26) has no such statement and the
  values look real — treat the Mullvad account + NodeMaven password in it
  as EXPOSED: rotate both, then purge history. Agent files/replies use
  placeholders only.
- Run-20 field confirmations: slice-27 daemon-only hint correct live;
  slice-26 cache fallback could NOT fire (no relays.json on that Mac —
  state predates the cache feature and no fetch succeeded since); the
  NodeMaven send-phase timeout is NOT retried by the current code (slice
  32 fixes); `cp` over the running binary killed it again (user habit —
  RUNBOOK §11e already says use install).
- Research recorded once in SOURCES.md: Surge DNS manual (overview +
  dns-server), Mullvad postinstall script, issue #4215, live relay-list
  measurement (753 KB, port_ranges, features).