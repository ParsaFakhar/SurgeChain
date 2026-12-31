# STATE — Run 39

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 39)

- Last `done:` = aaa5628 (slice 61, run-38 final write-up, PROJECT COMPLETE).
  Unchecked range aaa5628..HEAD = f079193 ONLY — the user replaced
  LAST_RUN.md (the 511-line field transcript that carried the real-looking
  NodeMaven password + Mullvad account) with a 230-byte note granting full
  authority to resolve the conflicting md notes left by the last two runs.
  HANDOFF-only, user-owned → no code to repair; code identical to the
  run-38 verified tree (slices 1–61 DONE, no TODO/IN PROGRESS markers).
- Baseline re-run this run (fresh sandbox, rustup stable 1.101.0; cc +
  pgrep present): build OK, **393/0**, clippy -D warnings exit 0, fmt
  exit 0 — green BEFORE any change. CONFIRMS the run-38 COMPLETE claim.
- LAST_RUN demand (2027-01-01): "resolve the contradiction and conflict on
  the md files on your own, full authority." → slice 62 (docs-only
  reconciliation). Concrete conflicts found:
  (1) STATE NEXT ACTION carried a STALE duplicate "Outstanding USER actions
      (unchanged): … TEST_PLAN A–M … 35ca652" paragraph (a run-37 leftover)
      beside the current A–N / 393 one → remove the duplicate.
  (2) "NodeMaven password still in LAST_RUN" (STATE NEXT ACTION + FINAL
      root-cause #6 / open-problems) is now STALE: the user's f079193
      replacement made the CURRENT LAST_RUN.md clean (0 credential tokens,
      verified by scan). The secrets remain only in git HISTORY (earlier
      LAST_RUN versions) → rotation + history purge stay USER actions;
      wording corrected to "history only; current LAST_RUN clean."
  (3) SOURCES run-38 audit row (dated 2026-12-30) said "password present in
      LAST_RUN (6×)" — accurate THEN; left as a dated historical record,
      superseded by a new run-39 row (current LAST_RUN clean).
- Historical run-38 audit lines "NEXT ACTION: slice 55 / stays slice 56"
  are a dated record of that run's start, NOT the current NEXT ACTION; the
  authoritative NEXT ACTION (below) is PROJECT COMPLETE. Left intact.
- SECURITY: agent files/replies use placeholders only; no secret copied.
  The current LAST_RUN.md is clean; git history still holds the old
  NodeMaven password + Mullvad account (rotate + purge = USER action).
- NEXT ACTION: PROJECT COMPLETE (run 39). Slice 62 = this reconciliation.
  Outstanding USER actions unchanged: macOS build + TEST_PLAN A–N, NodeMaven
  UDP toggle, credential rotation + history purge.

## Session-start audit (run 38)

- Last `done:` = 969f846 (run-37 audit). Unchecked range 969f846..HEAD =
  6231b33 + c4a85d1 (user rewrote LAST_RUN.md: field transcripts + 3 new
  demands) + 04b94e1 ("Scrub LAST_RUN.md" — an EMPTY commit, no diff).
  HANDOFF-only → no code to repair. Code identical to the run-37 verified
  tree. LAST_RUN is user-owned: not edited.
- Baseline re-run this run (fresh sandbox, rustup stable 1.101.0; cc +
  pgrep present; 8 GB / 4 cores): build OK, **377/0**, clippy -D warnings
  exit 0, fmt exit 0 — green BEFORE any change.
- LAST_RUN claims CHECKED by code read (macOS-only symptoms, cannot run
  here; labelled):
  (1) CONFIRMED test bug: `install::tests::first_on_path_picks_the_earliest_executable_copy`
      compares `first_on_path_in` (which `fs::canonicalize`s) against the
      raw tempdir path; on macOS `/var/folders/…` canonicalizes to
      `/private/var/folders/…` → the field's left≠right. Test-only fix.
  (2) PROBABLE [4/4] macOS failure ("os error 35" EAGAIN): `udp.rs` dials
      the FIRST TCP-connectable candidate and runs the SOCKS5 exchange on
      it only; a stale pinned IP that accepts TCP but never answers the
      greeting times out → read_exact EAGAIN → mislabeled Network "no TCP
      answer". Run 1 had ONE pinned IP (51.81.116.177); run 2 had five and
      worked. Fix: iterate candidates through the exchange + map
      WouldBlock/TimedOut to an honest "accepted TCP, no SOCKS5 answer"
      detail + reset nonblocking after connect_timeout.
  (3) CONFIRMED label bug: `api_client`/`api_relays` print "bootstrap path:
      no usable Surge listener" even when Surge's listener ANSWERED but its
      tunnel route failed (the `devices` transcript shows both lines).
  (4) "Mullvad didn't connect in Surge at all" (run 1, Oslo): shim handshake
      + tunnel DNS were OK; run 2 (Berlin) worked and Surge's listener was
      up. PROBABLE profile-not-reloaded/activated or a congested Oslo
      tcp2udp relay — not reproducible here; diagnosis + TEST_PLAN step.
- NEW demands (LAST_RUN 2026-12-30) → slices 56–59:
  (1) Thunderbird must ride the same residential IP as Chrome → slice 56.
  (2) Research a library to make the TCP/JA4T handshake "perfect macOS"
      → slice 59 (research-first; slice-52 verdict stands, re-confirmed).
  (3) Accept a full proxy string `host:port:user:pass` (HTTP 8080 for
      Multilogin), parse the NodeMaven username tokens (country/zip/sid/
      speed/norotate/filter), keep the template on `rotate` (new sid,
      sticky norotate login) → slices 57 (parse+persist+rotate) + 58 (HTTP
      mode rendering/checks/UDP routing).
- SECURITY unchanged: LAST_RUN still contains a real-looking NodeMaven
  password (6×) and a 16-digit Mullvad account; the "scrub" commit changed
  nothing. Rotation + history purge remain USER actions (35ca652). Agent
  files/replies use placeholders only.
- Research this run (rows land with slice 59): scrapfly TCP/IP-fingerprint
  guide + Surge http/https/h2-connect manual + PROTOCOL,STUN rule — see
  Notes (run 38).
- NEXT ACTION: slice 55 (macOS field bugfixes).
- TAKEOVER (this session): a second run-38 audit commit was prepared
  locally in a fresh clone before the pushed audit above was noticed;
  its push was rejected (branch moved), merge-tree confirmed a STATE.md
  conflict. The user declared THIS the only session (the stray commits
  were a mistake around the credential-leak nuking) and gave full
  conflict authority. The redundant UNPUSHED local audit was dropped
  (reset to origin/main; the pushed audit supersedes it — same findings
  plus baseline + label bug + research). No published history touched.
  Baseline re-verified by this session below before any code edit.
- RECONCILIATION (merge of the takeover note into the slice-55 work): the
  takeover's "next: re-verify baseline, then slice 55a" was written before
  this session's slice 55 landed. Slice 55 (a+b+c) is already COMPLETE and
  verified here — build OK, 379/0 (+2), clippy/fmt clean — so it is checked,
  not redone (PROTOCOL: a step already in history is checked). The two
  sibling commits (takeover note + slice-55 done) were merged with a normal
  merge commit; no force-push, no published history rewritten. NEXT ACTION
  stays slice 56.

## Session-start audit (run 37)

- Last `done:` = 4a96e96 (slice 53, PROJECT COMPLETE run 36) = HEAD.
  Unchecked range: EMPTY — no commits after the last done commit, working
  tree clean at clone. LAST_RUN.md still 0 bytes (user-owned, untouched,
  no new demands). Nothing to repair; project stays COMPLETE.
- Re-verified the run-36 green claim on the SAME tree in a fresh sandbox
  (rustup stable 1.101.0; cc + pgrep present; 8 GB / 4 cores): release
  build OK (`surgechain 2.3.0`), **377 tests / 0 failed**, clippy
  `--all-targets -D warnings` exit 0, `cargo fmt --check` exit 0.
  CONFIRMED — no code or doc change needed.
- NEXT ACTION unchanged: PROJECT COMPLETE; only the user actions below
  remain (macOS build + TEST_PLAN A–M, NodeMaven UDP toggle, credential
  rotation + history purge). Exact macOS commands re-issued in the
  run-37 chat reply (the run-36 reply was lost to the cut-off).

## Session-start audit (run 36)

- Last `done:` = 8a0442f (slice 50). Unchecked range 8a0442f..HEAD =
  e895293 (slice-51 declaration, STATE-only) + 0a3cd71 (probe core + unit
  tests) + c03405b (integration tests). The run-35 session was cut off
  before the checks (seventh cut-off; code survived, verification lost —
  same pattern as 32/34). LAST_RUN.md still 0 bytes (user-owned, untouched).
- Baseline on the unchecked tree BEFORE any change: build OK, **373 tests /
  0 failed** (+19), clippy -D warnings clean, fmt FAILED (7 diffs, all in
  the new slice-51 files) → whitespace-only rustfmt fix 1d76cdf.
- Code review + live DNS measurement found TWO real bugs in the wip code
  (both fixed; +4 tests → **377/0**):
  (1) TXT whoami parser: the WIRE format is SEPARATE character-strings
      "ip" + "<addr>" (rdata hexdump from 8.8.8.8 / 1.1.1.1 /
      208.67.222.222); run-35's "confirmed" single-string format was
      Google's DoH JSON CONCATENATION. The old parser would have silently
      fallen through to the OpenDNS A fallback on every TXT answer.
      Fix be898e7 (+2 unit tests; concatenated form still accepted).
  (2) BND.ADDR 0.0.0.0 ("same host as the TCP connection") through the
      ConnectForwarder resolved to the forwarder's 127.0.0.1, not the
      gateway — datagrams would go nowhere and surface as a misleading
      NoAnswer. check() now takes gateway_ips and re-pins the relay;
      no pin + loopback peer = actionable Other naming the [Host] pin.
      Fix c32d353 + integration tests a6d3207 (UnspecifiedBnd mode ×2).
- Final checks green: build OK, 377/0, clippy -D warnings exit 0, fmt
  exit 0 (stable 1.101.0; cc + pgrep present; 8 GB / 4 cores). Slice 51
  done commit lands here. SOURCES run-36 rows landed in 29b46a4.
- Slice-52 research done this run (read-only; rows land with slice 52):
  ips.al/tls's "Linux/Android" is the TCP OS guess (JA4T from the SYN),
  NOT the TLS fingerprint; FoxIO + the site itself confirm a proxy's TCP
  fingerprint replaces the client's; TLS is end-to-end through the chain.
  Findings summarized in Notes (run 36).
- NEXT ACTION from c03405b's "next:": full checks → done; continue with
  slice 52 (TLS-fingerprint research write-up).

## Session-start audit (run 35)

- Last `done:` = ba68562 (slice 49). Unchecked range ba68562..HEAD =
  dc7bafe/80297aa (HANDOFF-only declarations/audit), b58a20e (user emptied
  LAST_RUN.md — still 0 bytes, treated as user-owned), and the slice-50
  CODE: e01d9de (leak-guard core), 7ca3e9b (integration tests), c8b1468
  (exact-key test fix). The run-34 session was cut off before the checks
  (sixth cut-off; code survived, verification lost — same pattern as 32).
- Code review: nothing half-finished. merge_profile strips ALL managed
  regions first, so an opt-out re-render removes a previously pinned
  [Host] block; pin_gate_host rejects reserved answers; state leak_guard
  defaults true / host_ips empty for old files; config leak_guard is
  Option<bool> with default-ON semantics in apply_config/config_init.
- Checks on the unchecked tree: build OK, **354 tests / 0 failed** (+13),
  clippy -D warnings exit 0, fmt FAILED (3 diffs in the new code) →
  whitespace-only rustfmt fix 8cf1348, then ALL checks re-run green
  (build OK, 354/0, clippy/fmt clean). Slice 50 done commit lands here.
- Fresh sandbox: rustup stable 1.101.0; cc + pgrep present; 8 GB / 4 cores.
- NEXT ACTION from c8b1468's "next:": re-run full checks → done; continue
  with slice 51 (verify [4/4] UDP-relay check).

## Session-start audit (run 34)

- Last `done:` = ba68562 (slice 49). Unchecked range ba68562..HEAD =
  dc7bafe (slice-50 declaration, STATE-only) + b58a20e (user). HANDOFF-only
  → nothing to repair; no code changed since slice 49.
- User commit b58a20e says "adding notes to LAST_RUN" but the diff EMPTIES
  LAST_RUN.md (0 bytes now; -16 lines). The removed text is exactly the
  run-33 demands already sliced as 49–53 (UK leak results, keep WebRTC ON,
  ips.al/tls fingerprint research). No NEW demands. LAST_RUN treated as
  user-owned: not edited, not restored (same handling as run 29).
- NEXT ACTION from dc7bafe's "next:": read dns_fallback wiring, implement
  the slice-50 rendering (fix design (a)–(e) below).
- Baseline checks this run: see "How to check" (run-34 row added when the
  checks finish).

## Session-start audit (run 33)

- Last `done:` = 036eb77 (slice 47, PROJECT COMPLETE run 32). Unchecked
  range 036eb77..HEAD = 12b9c65 only (user rewrote LAST_RUN.md, +16/-54).
  HANDOFF-only → nothing to repair. Reopened by NEW demands, not code.
- NEW LAST_RUN demands (2026-12-29):
  (1) DNS-leak + WebRTC-leak sites must show UK (the chosen residential
      exit country), NOT the real country (Norway). HARD CONSTRAINT: do
      NOT disable WebRTC or harden-browser settings — disabling alarms
      fingerprinters; the traffic must be ROUTED through the residential
      proxy instead. Field symptom: INCONSISTENT results — sometimes the
      real IP, sometimes USA, sometimes a DIFFERENT UK IP. → slices 49–50.
  (2) https://ips.al/tls reports TLS fingerprint "linux/android" on the
      macOS device. Research: can the TLS fingerprint be made macOS?
      Does the NodeMaven exit change it / can it be kept unchanged?
      User expects this may be hard. → slice 51 (research-first).
- Code surface (read, confirmed): [General] dns-server = 10.64.0.1
  (Mullvad resolver INSIDE the tunnel → egresses at the Mullvad relay,
  Norway — probable DNS-leak-test "Norway" source); ipv6 = false;
  NodeMaven socks5 udp-relay=true, underlying-proxy=Mullvad;
  [Rule] PROCESS-NAME Chrome → NodeMaven-GB, FINAL,Mullvad (non-Chrome
  apps + any UDP the SOCKS5 path drops egress at Mullvad). Mechanisms
  to be confirmed by slice-49 research before any code change.
- Baseline checks on the unchecked tree CONFIRMED (slice 48, fresh
  sandbox, stable 1.101.0, cc + pgrep present, 8 GB / 4 cores): build OK,
  341 tests / 0 failed, clippy -D warnings exit 0, fmt clean — BEFORE any
  code change. Nothing to repair.

## Session-start audit (run 32, confirmed from git + checks)

- Last `done:` = 03ba714 (slice 44). Unchecked range 03ba714..HEAD:
  0fc6a78 + db08ae0 (run-31 declarations/audit, HANDOFF only), 22c3f7a →
  d255816 (slice-45 CODE: net::ConnectForwarder + unit tests, forwarder
  integration tests in tests/socks5.rs, nm_check_routed[_with_target] +
  route reorder wired into setup/verify/rotate/config-init/api_client/
  api_relays/trusted_doh_view/api_paths, tests/nm_route.rs), 856a487 +
  5058bb9 (user LAST_RUN notes). Working tree clean at clone.
- The run-31 session DID push the slice-45 code (its own STATE audit
  "no code yet" was written BEFORE those commits), then was cut off
  before the checks/done commit and the SOURCES rows — fifth cut-off,
  but this time only verification + notes were lost, not code.
- LAST_RUN claims CHECKED on the unchecked tree BEFORE any change:
  build OK, **341 tests / 0 failed** (+11: 2 forwarder unit, 3 socks5
  CONNECT integration, 6 nm_route), clippy -D warnings exit 0, fmt
  clean — the claimed 341/0 + CLIPPY=0 + FMT=0 are CONFIRMED. Fresh
  sandbox: rustup stable 1.101.0; cc + pgrep present; 8 GB RAM / 4 cores.
- Code review: nothing half-finished. ConnectForwarder is really used
  (nm_check_routed_with_target + api_paths doctor routes); all four
  nodemaven::check callers now go through nm_check_routed; Ok/Auth
  final, transport failure/no listener → labeled direct bootstrap.
  reqwest#2947 re-confirmed OPEN ("only allows a single proxy at a
  time") — row recorded in SOURCES.md with this commit.
- Slice-46 research from the cut-off session was chat-only (no SOURCES
  rows); re-fetched and confirmed this run: Surge kb FAQ, DNS
  overview/advanced/encrypted-dns, Enhanced Mode/VIF lockdown,
  wireguard.com known-limitations, tailscale#15526 (172.20.10.* hotspot).
- The 524-line field transcript (git 27d1849) remains the demand source
  for slices 45–47; the current LAST_RUN adds no new demand.

## Run-27 audit + field findings (basis for slices 42–47)

- Last `done:` = c0148a8 (slice 40, PROJECT COMPLETE). Unchecked range
  c0148a8..HEAD = 27d1849 only (user rewrote LAST_RUN.md, +515/-21: a full
  field debugging transcript). HANDOFF-only → nothing to repair. Reopened
  by the new field round, not by unfinished code.
- Baseline green BEFORE any change: build OK, 296 tests / 0 failed,
  clippy -D warnings clean, fmt clean (stable 1.101.0). cc + pgrep present;
  toolchain still installed from run 26; 8 GB RAM / 4 cores.
- FIELD CONFIRMATIONS (2026-12-28T22:28 transcript, new 2.3.0 binary):
  slice 38 WORKS live — install said "plain `surgechain` currently runs
  /Users/…/bin/surgechain (earlier on PATH); installing there" and
  overwrote it; `command -v` then named the new copy. Slice 39 WORKS live —
  system answer 10.10.34.35 flagged "!! RESERVED/PRIVATE", deep probe
  printed the hijack lines, verdict POISONED DNS. Setup SUCCEEDED via the
  NodeMaven retry: device slots **4/5** (NOT 0/5 — the live list again
  contradicts the old "no device" claim), registered 'rested diver' →
  10.158.200.77, relay no-osl-wg-101 (141.98.253.5), handshake 172 ms,
  verify all green, ipinfo.io shows UK in Surge Enhanced mode. The real IP
  45.83.223.193 opens TCP (157 ms) but TLS dies after 10 s → SNI/DPI filter
  on the real IP too; NodeMaven (socks5h) is the working path.
- NEW BUGS / DEMANDS from LAST_RUN (→ slices 42–46):
  (1) `relay --mullvad-location 'Netherlands/Amsterdam'` picked
  nl-ams-wg-201 (169.150.196.2) then "error: unterminated surgechain
  managed block … refusing to rewrite"; afterwards "not connecting at
  all". ROOT CAUSE found in code: relay does `state::save` BEFORE
  `rewrite_conf` (commands/mod.rs ~1352/1357) — when the rewrite fails,
  state.json points at the NEW relay while the profile keeps the OLD one;
  the shim restarts onto the new relay, Surge still has the old peer →
  broken chain. Also `doctor --fix`/rewrite_profile dead-ends on the same
  unterminated block (no recovery path). → slice 42.
  (2) `devices` prompts "Mullvad account number (16 digits)" and fails
  direct (Connection refused) — it never loads the saved config account
  and has no NodeMaven/Surge fallback. User: "remove the asking … you
  should already have the info from the setup command". → slice 43.
  (3) Mullvad server rotation wanted: another server in the SAME location
  (Norway/Oslo) or an argument to change country. → slice 44.
  (4) "we should never directly connect to nodemaven, only through
  Mullvad" — the tool's own probes (setup preflight, verify [3/3], rotate
  post-check, doctor) dial NodeMaven DIRECTLY; the data plane already
  rides Mullvad (underlying-proxy). Bootstrap paradox: first setup has no
  tunnel yet. → slice 45 (research + feasible routing).
  (5) Surge app settings checklist (ON/OFF/values, esp. the DNS section)
  + research the DNS timeout (10.64.0.1:53) / near-zero throughput under
  Chrome load. Network is 172.20.10.9/172.20.10.1 (iPhone-hotspot range,
  PROBABLE); resolvers 1.1.1.2/9.9.9.9 but answers hijacked to 10.10.34.35
  + a DNS64-looking v6 2001:4188:2:600:10:10:34:35. → slice 46.
  (6) Constraints: repo lives in ~/Documents/SurgeChain; ALL transcript
  names/paths are fake/mocked — no hardcoding, modern practices.
- SECURITY unchanged: creds in PUBLIC history (35ca652) still look real;
  rotate + purge remain user actions. Transcript creds declared fake by
  the user (unverified). Agent files/replies use placeholders only.

## Earlier audits (runs 20–31, compressed; details in SOURCES/FINAL/CHANGELOG)

- Run 31: unchecked range HANDOFF-only at its start (slice-45 declaration
  + user LAST_RUN note); run-30's slice-45 edits were chat-only and lost
  (fourth cut-off). Baseline 330/0 green. Implemented slice 45 in six wip
  commits (code + tests all pushed), cut off before checks/done/SOURCES.
- Run 30: unchecked range = slice-43 code+tests (run-29 wip, complete) +
  user LAST_RUN note. Baseline 318/0 green → slice 43 done commit; slice
  44 landed 330/0 (+12). Slice-45 research done (reqwest#2947: one proxy
  per client, no chaining → hand-built CONNECT forwarder); the slice-45
  code edits were claimed in chat but never pushed (see run-31 audit).
- Run 29: unchecked range HANDOFF-only (slice-43 declaration, no code;
  user emptied LAST_RUN.md). Baseline 306/0 green. Implemented slice-43
  code + tests in wip commits, claimed 318/0, cut off before the done
  commit; run 30 verified the claim and landed the done commit.
- Run 28: unchecked range = run-27 audit + slice-42 declaration + 9ef532a
  (slice-42 recovery code, no tests). Baseline 296/0 green. Slice 42
  landed complete (306/0): commit_conf_then_state, backup recovery,
  strict marker alternation, next_header ignores managed-region headers.
- Run 26: unchecked range = slice-40 docs (RUNBOOK/TEST_PLAN/CHANGELOG/
  SOURCES landed in the cut-off run-25 session) + user LAST_RUN paste
  update fcaf70a. Baseline 296/0 green; no code changed. Finished slice 40
  (FINAL.md rewrite + SOURCES run-26 row + STATE done). PROJECT COMPLETE.

- Run 25: unchecked range HANDOFF-only (slice 39 declared, no code + user
  LAST_RUN rewrite a1023e7). Baseline 293/0 green. LAST_RUN device-check
  claim audited: live `mv.devices()` GET, 0 devices → create directly,
  `keep` only protects against auto-evict, `--reuse-device` validated
  against the live list → NOT reproducible in current code (old
  PATH-shadowing binary's behavior). Slice 39 landed: 296/0 (+3), live
  hosts-poisoning rehearsal → POISONED DNS, honest → Works.

- Run 23: unchecked range HANDOFF-only (slice 36 declared, no code; user
  LAST_RUN pasted the lost auto-evict design, settling A7/A8 in favor of
  auto-evict-by-default for setup with --no-auto-evict). Baseline 278/0
  green. Slice 36 implemented that design (288/0).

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
39. DONE (run 25; 296 tests green (+3), clippy/fmt clean) — doctor
    --network flags a private/reserved system answer (the 10.10.34.36
    hijack): net::health::is_reserved (RFC1918, loopback, link-local,
    CGNAT 100.64/10, 0/8, broadcast, TEST-NET; v6 ULA/link-local/loopback/
    unspecified/2001:db8), Resolved::summary appends "!! RESERVED/PRIVATE
    — a hijacked answer", verdict() = PoisonedDns for an ALL-reserved
    system answer with dead TCP even with NO trusted DoH view (mixed
    reserved+public stays IpBlocked; Works still wins first). deep_probe
    prints the hijack explanation + next steps (grep /etc/hosts, NodeMaven
    socks5h bypasses local DNS) before any probe result; the PoisonedDns
    verdict wording covers the no-trusted-view case; the DoH-unavailable
    note no longer contradicts a decisive reserved answer. Live sandbox
    rehearsal: /etc/hosts → 10.10.34.36 → DNS line flagged, hijack lines,
    trusted 45.83.223.193 probed 206, verdict POISONED DNS (reserved
    wording); honest answer → no flag, Works, rc=0; hosts restored.
    Files: src/net/health.rs (+3 unit tests), src/commands/mod.rs.
40. DONE (run 26; final write-up, last slice) — RUNBOOK §10e reserved-
    answer paragraph + §11f PATH-shadow note (8f69a27), TEST_PLAN step K
    + run-25 header (3873f7e), CHANGELOG runs 24–25 (d654626), SOURCES
    rows (0097251) all landed in the cut-off run-25 session and audited
    complete here; run 26 added FINAL.md rewritten for runs 24–25
    (5e5ccb8) + the SOURCES run-26 audit row (350c4ad). Checks green on
    the final tree: build OK, 296/0, clippy/fmt clean; no code changed
    this run. NO binary deliverable (user builds on macOS); exact
    commands in the chat reply. PROJECT COMPLETE. (Reopened by run 27:
    new field debugging round.)
41. DONE (run 27) — session-start audit above; baseline 296/0 + clippy/fmt
    green; unchecked range was the user's LAST_RUN rewrite only.
42. DONE (run 28; 306 tests green (+10), clippy/fmt clean) — relay/profile
    robustness (the "not connecting at all" bug), three layers:
    (a) ATOMICITY — commands::commit_conf_then_state rewrites the profile
    BEFORE saving state.json; relay AND rotate use it; a failed rewrite
    leaves state + profile + chain on the old relay/session, and the shim
    restart happens only after a successful commit.
    (b) RECOVERY (run-27 wip 9ef532a, audited here) — write_profile rebuilds
    from the newest balanced .bak-* backup when the live managed block is
    corrupt; the corrupted file is still backed up first (user edits
    recoverable), loud warning; no clean backup → the old refuse.
    (c) TWO DEEPER BUGS the new tests caught, both fixed: (1) a dropped
    MID-FILE close paired with a later block's close and silently ATE the
    user's lines between blocks — strip_managed now refuses a nested open,
    managed_blocks_balanced requires strict open/close alternation (stray
    close = corruption too); (2) ROOT CAUSE of the field corruption:
    merge_profile inserted the Rule block INSIDE the WireGuard region
    appended at EOF on legacy takeover (next_header counted the region's
    internal [WireGuard mullvad] header as a user section boundary) — the
    tool itself emitted nested opens; Surge re-saving such a file is the
    plausible source of the dropped marker. next_header now ignores
    headers inside managed regions. Files: src/commands/mod.rs,
    src/surge/mod.rs, tests/surge.rs (+6), tests/relay.rs (new, 4).
43. DONE (run 30; code landed in run-29 wip 43003e2/620e9db/f6a4eb5,
    audited + checks green here: 318 tests (+12), clippy/fmt clean) —
    saved account + API fallback for read commands (field: `devices`
    prompted for the account although setup saved it, then died on a
    bare direct dial): account_or_ask = flag/env → state.json →
    config.json → prompt (LAST resort, empty strings skipped);
    nm_proxy_from_dir = state full username → config base login → None;
    api_client for devices/evict = explicit --api-proxy honored ALONE,
    else cheap probe_api (Range bytes=0-0, 12 s) per route direct →
    NodeMaven (saved creds) → Surge 6152, first 2xx wins, block page
    (non-2xx) = next route; locations = api_relays + cache fallback
    (outer catch also covers a dead explicit proxy). Files:
    src/commands/mod.rs (+6 unit tests: account precedence, nm_proxy
    precedence), tests/devices.rs (new, 6 offline binary tests: saved
    account no prompt, config fallback, no-account error names the
    flag, evict too, dead explicit proxy alone, locations from cache /
    keeps API error without cache). Live route-switching is macOS/live
    API only (TEST_PLAN).
44. DONE (run 30; 330 tests green (+12), clippy/fmt clean) — Mullvad server
    rotation (user: "rotating on Norway/Oslo on another server, or … an
    argument to even change the country"): pick_relay_avoiding(data, want,
    rng, avoid) in src/relay.rs; pick_relay = no-avoid wrapper (setup
    unchanged). relay() passes the current hostname: a bare `surgechain
    relay` lands on ANOTHER server in the SAME location; an explicit
    hostname request wins over avoidance; a single-relay location widens
    to the same COUNTRY (loud warning); a single-relay country keeps the
    current server (warning, rotation impossible). Country/city change =
    existing --mullvad-location. relay() also gained the same outer cache
    catch as locations: an explicit --api-proxy that is down no longer
    blocks rotation when the cache knows the relays. cli.rs help updated.
    Tests: 7 unit (both rotation directions, case-insensitive avoid,
    explicit hostname wins, country widen, single-relay country keeps,
    any-pool avoids, no-avoid parity) + 5 offline binary in tests/relay.rs
    (bare relay rotates + alternates from cache, explicit current hostname
    honored, country change, single-relay location widens, no-cache keeps
    the API error + state untouched). Files: src/relay.rs,
    src/commands/mod.rs, src/cli.rs, tests/relay.rs.
45. DONE (run 32; code landed in run-31 wip 22c3f7a→d255816, audited +
    checks green here: 341 tests (+11), clippy/fmt clean) — NodeMaven
    only through Mullvad (user demand 2026-12-28). net::ConnectForwarder:
    local 127.0.0.1:0 listener, per connection `CONNECT host:port`
    through Surge 6152, 2xx-only then bidirectional pipe; non-2xx/dead
    upstream closes the client (reqwest sees a transport failure, never
    a fake tunnel); stop-on-drop, 100 ms tick, 10 s CONNECT head budget,
    8 KB head cap. commands::nm_check_routed[_with_target]: Surge up →
    socks5h check via the forwarder (rides Mullvad); Ok/Auth FINAL (no
    direct retry); transport failure or no listener → DIRECT dial
    labeled "bootstrap path" (first setup has no tunnel — the paradox).
    Wired into all four callers: setup preflight, verify [3/3] (relabel
    "through Mullvad when Surge is up"), rotate post-check, config init.
    trusted_doh_view: Surge first (plain HTTP proxy), then NodeMaven,
    then direct; notes accumulate. api_client + api_relays route order
    direct → Surge (via Mullvad) → NodeMaven direct (labeled bootstrap);
    relay_cache_or_err prefers Surge while the chain is up. doctor
    --network api_paths adds "Surge 6152 (via Mullvad)" + "NodeMaven via
    Mullvad" (forwarder) routes; direct NodeMaven routes relabeled
    bootstrap. Tests: 2 forwarder unit (dead upstream closes client;
    drop frees the port), 3 socks5 CONNECT integration (ok + fixed
    target head, 502 → transport failure, dead proxy fast), 6 nm_route
    (fake Surge on real 6152, PORT_LOCK-serialized: routed ok, Auth
    final, transport fallback, no-listener bootstrap, verify binary
    label/wiring ×2). Files: src/net/mod.rs, src/commands/mod.rs,
    tests/socks5.rs, tests/nm_route.rs (new). Live chain behavior is
    macOS-only (TEST_PLAN step L, slice 47).
46. DONE (run 32; checks green on the final tree: build OK, 341/0,
    clippy/fmt clean; docs-only, no code changed) — research + Surge
    settings checklist. SOURCES rows (7c90adc): kb FAQ (2000 ms
    handshake → 2000 ms DNS probe = the poor-network notification;
    DNS-hijack failure → IP-only Dashboard; QUIC double-retransmission
    meltdown; VIF conflicts AdGuard/Viscosity/Little Snitch; skip-proxy
    semantics; Managed-profile edit refusal), DNS advanced (fake-IP
    198.18.0.2, pool 198.18.0.0/15, TTL 30 s, hijack-dns, always-real-ip,
    allow-dns-svcb false), encrypted-dns (traditional servers then only
    connectivity-test + bootstrap; follow-outbound-mode DEFAULT FALSE =
    DIRECT), Enhanced Mode + vif-lockdown (Mac 6.13+ beta), wireguard.com
    (TCP mode explicitly unsupported — validates the shim), tailscale
    #15526 (172.20.10.* = Apple hotspot, CONFIRMED), DNS64 octet-embedding
    analysis (mechanism confirmed, field attribution PROBABLE), overview
    re-fetch (5 s lookup fail, immediate connection fail Mac 6.12+,
    optimistic cache). RUNBOOK §12 (79eb78d): 12a mechanism + mitigations
    (keep block-quic, rotate relay, reduce parallel load, --dns-fallback
    trade-off), 12b app ON/OFF/values table incl. the DNS section, 12c
    hotspot immunity (socks5h + tunnel DNS + relay-by-IP).
47. DONE (run 32; final write-up, last slice) — RUNBOOK §10a route order
    + new sample output, §10e DoH Surge-first, §11b automatic day-to-day
    routing + verify [3/3] label, new §10f NodeMaven-only-through-Mullvad
    + bootstrap exception (c28160e); TEST_PLAN run-32 header (341) +
    step L (live routed check, Auth-final, bootstrap/transport labels,
    Surge-first doctor/devices routes, corrupt-profile recovery
    rehearsal) + unverified items (2b92bba); CHANGELOG runs 26–32
    (351c424); SOURCES run-32 final audit row (e8090d0); FINAL.md
    rewritten for runs 26–32 (1038ef8); STATE (this commit). Checks
    green on the final tree: build OK, 341/0, clippy/fmt clean; no code
    changed since slice 45. NO binary deliverable (user builds on
    macOS); exact commands in the chat reply. PROJECT COMPLETE.

48. DONE (run 33) — session-start audit above + baseline checks on the
    unchecked tree: build OK, 341/0, clippy -D warnings clean, fmt clean
    (stable 1.101.0). No code changes. Files: HANDOFF/STATE.md.
49. DONE (run 33; research-only, no code changed; baseline checks green) —
    leak-path research: 12 SOURCES rows (Surge udp/socks5/general/
    encrypted-dns/dns-overview manuals, NodeMaven UDP/sticky/filter docs,
    Mullvad dns-leaks guide, dnsleaktest mechanism, WebRTC candidate
    semantics). Diagnosis + fix design in Notes below, every mechanism
    labelled confirmed/probable/unverified. Key findings: NodeMaven
    residential UDP needs a dashboard toggle (OFF by default); Surge
    DoH goes DIRECT unless follow-outbound-mode=true, and falls back to
    DIRECT when the matched proxy's server is a domain (needs a [Host]
    pin); 10.64.0.1 egresses at the Mullvad relay (Norway); sticky-peer
    substitution explains "different UK IP"; browser DoH is the probable
    "USA". Files: HANDOFF/SOURCES.md, HANDOFF/STATE.md.
50. DONE (run 35; code landed in run-34 wip e01d9de/7ca3e9b/c8b1468,
    audited + rustfmt-fixed 8cf1348 + checks green here: 354 tests (+13),
    clippy/fmt clean) — leak-guard profile rendering, slice-49 design
    (a)–(e): [General] udp-policy-not-supported-behaviour=REJECT,
    hijack-dns=*:53, encrypted-dns-server=https://8.8.8.8/dns-query +
    encrypted-dns-follow-outbound-mode=true, icmp-forwarding=false,
    ipv6-vif=auto (dns-server stays 10.64.0.1, ipv6 stays false);
    [Rule] PROTOCOL,DOH,<NodeMaven> before FINAL (is_owned_rule aware);
    [Host] gate pin resolved at setup by pin_gate_host (routes Surge →
    NodeMaven socks5h → direct DoH; reserved answers rejected; omit+warn
    when unresolvable), persisted as nodemaven.host_ips, rotate/relay keep
    it, rewrite_conf warns when the pin is missing; --no-leak-guard
    opt-out persisted in state (serde default true) + config (Option<bool>,
    apply_config OR-merge, describe, config init --leak-guard/--no-leak-guard).
    Dry run stays offline (no pin) and says so. Files: src/surge/mod.rs,
    src/state.rs, src/config.rs, src/cli.rs, src/commands/mod.rs,
    tests/surge.rs, tests/state.rs, tests/setup_dry_run.rs. Live DoH-egress
    geo + WebRTC srflx are macOS-only (TEST_PLAN, slice 53).
51. DONE (run 36; code landed in run-35 wip 0a3cd71/c03405b, audited +
    rustfmt-fixed 1d76cdf + TWO bug fixes here: 377 tests (+23 vs slice
    50), clippy/fmt clean) — verify [4/4] UDP-relay check: src/net/udp.rs
    SOCKS5 UDP ASSOCIATE (RFC1929 auth, rep-code mapping, BND parse) + DNS
    whoami (TXT whoami.ds.akahelp.net @8.8.8.8, fallback A myip.opendns.com
    @208.67.222.222) reveals the UDP exit IP = the WebRTC srflx candidate;
    TCP control rides the ConnectForwarder when Surge is up (bootstrap
    direct otherwise, pinned host_ips preferred); UDP-vs-TCP exit compare
    + ipinfo geo on mismatch (a non-UK UDP exit fails verify); dashboard-
    toggle guidance on refusal; --no-udp-check opt-out; labels /4 ([2/4] =
    the tunnel-DNS data-plane line). Run-36 fixes: (a) TXT parser reads the
    WIRE format — separate "ip" + "<addr>" character-strings (run-35's
    DoH-JSON "ip<addr>" view was concatenated; live hexdump confirmed,
    SOURCES run-36 row); (b) a 0.0.0.0 BND.ADDR through the forwarder is
    re-pinned to nm.host_ips (the TCP peer is 127.0.0.1, not the gateway);
    no pin + loopback peer = actionable Other naming the [Host] pin.
    Files: src/net/udp.rs (new), src/net/mod.rs, src/cli.rs,
    src/commands/mod.rs, src/deploy.rs (comment), tests/udp.rs (new, 13),
    tests/nm_route.rs. Live UDP-relay behavior (dashboard toggle, source
    validation, Enhanced-Mode datagram path) is macOS-only (TEST_PLAN,
    slice 53).
52. DONE (run 36; research-only, no code changed; checks green: build OK,
    377/0, clippy/fmt clean) — TLS-fingerprint research write-up: the
    ips.al/tls "linux/android" line is the **JA4T TCP OS guess** (SYN
    window/options/MSS/scale), NOT a TLS verdict — it shows the NodeMaven
    residential exit peer's OS (Android/Linux peers common; PROBABLE
    attribution, CONFIRMED proxy mechanism per FoxIO + the site's own
    docs). The TLS ClientHello passes end-to-end unchanged (SOCKS5/WG/shim
    carry bytes; Chrome's hello is near-identical across OSes anyway) →
    "Chromium" guess is correct; keep MITM OFF (Surge re-originates TLS
    only for [MITM] hostnames; the tool preserves but never enables MITM).
    The RTT-gap + MTU checks flag any multi-hop chain regardless of OS.
    NO macOS-TCP lever exists with a residential SOCKS5 exit (no OS
    targeting at NodeMaven; a pure Mullvad tunnel preserves the Mac's SYN
    but loses the UK residential IP); UA spoofing refused per task
    constraints. Deliverables: 4 SOURCES rows (2b62835) + RUNBOOK §13a–d
    (b08db65). Files: HANDOFF/SOURCES.md, RUNBOOK.md, HANDOFF/STATE.md.
53. DONE (run 36; final write-up, last slice) — RUNBOOK §12b DNS rows
    refreshed for the slice-50 leak-guard rendering + ipv6-vif/REJECT/
    icmp/[Host]-pin rows + MITM→§13c + new §12d (diagnosis, rendering,
    opt-out, dashboard toggle, residual honesty) + verify labels /4
    everywhere (6e00f3c); TEST_PLAN run-36 header (377) + /4 labels in
    E/L + step M (leak-guard rendering, [4/4] refusal→toggle-ON live
    sequence, DNS-leak/WebRTC UK expectations, opt-outs, ips.al/tls
    §13d expectations) + unverified items (43604dc); CHANGELOG runs
    33–36 (4e5a49d); FINAL.md rewritten for runs 33–36 (8c2f23a);
    SOURCES run-36 final audit row (bfbb24a); STATE (this commit).
    Checks green on the final tree: build OK, 377/0, clippy -D warnings
    clean, fmt clean; no code changed since the slice-51 fixes. NO
    binary deliverable (user builds on macOS); exact commands in the
    chat reply. PROJECT COMPLETE.
54. DONE (run 38) — session-start audit above + baseline 377/0 green on
    the unchanged code; LAST_RUN claims verified by code read; new demands
    sliced 55–61. Reopened by the user's field results, not by code drift.
55. DONE (run 38; checks green: build OK, 379/0 (+2), clippy -D warnings
    exit 0, fmt exit 0) — macOS field bugfixes: (a) install test compares
    canonical paths (fs::canonicalize), fixing the /private/var vs /var
    macOS-only failure (test-only); (b) udp.rs check() iterates ALL
    pinned/resolved candidates through the whole SOCKS5 exchange (a stale
    pin that accepts TCP but never answers falls through to the next),
    maps WouldBlock/TimedOut to an honest "accepted TCP, did not answer …
    timeout" detail, resets nonblocking after connect_timeout, Network
    hint names the stale [Host] pin; +2 tests (silent-TCP honest timeout,
    stale-first-pin fall-through on 127.0.0.2); (c) api_client/api_relays/
    nm_check_routed/udp_check_routed fallback labels distinguish "Surge
    listener answered but its tunnel route failed" from "no usable Surge
    listener" (nm_route label assertion updated). Files: src/install.rs,
    src/net/udp.rs, src/commands/mod.rs, tests/udp.rs, tests/nm_route.rs.
    Live macOS proof → TEST_PLAN (slice 61).
56. DONE (run 38; checks green: build OK, 380/0 (+1), clippy/fmt clean) —
    Thunderbird rides the residential exit: default PROCESS-NAME rule is now
    Chrome + Thunderbird (/Applications/Thunderbird.app/,NodeMaven-GB,
    include-children); both point at the NodeMaven policy so is_owned_rule
    strips/re-renders them idempotently; --process-rule override still
    replaces the default entirely. Files: src/surge/mod.rs (+default test,
    ownership assertion), tests/surge.rs (render + idempotency assertions).
    Live macOS proof → TEST_PLAN (slice 61).
57. DONE (run 38; checks green: build OK, 391/0 (+11), clippy -D warnings
    exit 0, fmt exit 0) — full-proxy input `--proxy host:port:user:pass`:
    parse_proxy_string + parse_username_tokens rebuild Location +
    UsernameOptions from the username tokens (country/region/city/zip/isp/
    sid/ttl/filter/speed/norotate/type/ipv4; unknown token refused; no sid =
    rotating); Transport enum (socks5/http, from_port 8080=http, explicit
    --proxy-transport override) persisted in state with the options template
    (serde defaults keep old files loading: options None, transport socks5).
    setup uses the pasted host/port/creds/template (explicit --sid wins);
    rotate keeps the template and swaps ONLY the sid (sticky norotate/zip/
    speed survive; flags override; old state falls back to flags). [3/4]
    credential check + Surge [Proxy] line are transport-aware (http carries
    no udp-relay; the CONNECT forwarder is a transparent tunnel so the local
    probe speaks http or socks5h through it). +6 parser unit tests, +4
    integration (rotate template swap, explicit-sid pin, dry-run http
    rendering, HTTP-proxy Proxy-Authorization check), +1 state round-trip.
    Files: src/nodemaven/mod.rs, src/state.rs, src/cli.rs, src/surge/mod.rs,
    src/commands/mod.rs, tests/proxy.rs (new), tests/state.rs. UDP/WebRTC
    routing in HTTP mode is slice 58. Live macOS proof → TEST_PLAN (61).
58. DONE (run 38; checks green: build OK, 393/0 (+2), clippy/fmt clean) —
    HTTP-mode UDP/WebRTC routing: in HTTP mode proxy_block adds a SOCKS5 UDP
    sibling `<policy>-UDP = socks5,…,1080,…,udp-relay=true,underlying-proxy=
    Mullvad` (same creds = same sticky exit) and rule_block adds
    `PROTOCOL,STUN,<policy>-UDP` BEFORE the process rules so WebRTC STUN
    rides the sibling, not the UDP-less http policy (which the leak guard
    would REJECT). is_owned_rule recognizes the STUN rule (idempotent
    takeover). udp_check_routed dials the gate's SOCKS5 port (1080) for
    [4/4] in HTTP mode (UDP ASSOCIATE is SOCKS5-only), labeled. SOCKS5 mode
    unchanged (no sibling/STUN rule). +2 surge tests (http sibling+STUN
    idempotent, socks5 has none) + ownership assertions. Files:
    src/surge/mod.rs, src/commands/mod.rs, tests/surge.rs. Live macOS proof
    → TEST_PLAN (61).
59. DONE (run 38; research-only, no code changed; checks green on the
    slice-58 tree: build OK, 393/0, clippy/fmt clean) — demand-2 verdict:
    NO client-side library makes the TCP/JA4T handshake "perfect macOS"
    through a residential SOCKS5/HTTP exit. uTLS/curl-impersonate/curl_cffi/
    tls-impersonate-proxy shape TLS (JA3/JA4) + HTTP/2, not the kernel SYN;
    the proxy terminates TCP so the site sees the exit peer's stack (FoxIO
    primary + scrapfly guide). The TLS guess is already correct (Chromium,
    end-to-end). Real levers are all exit-side: provider OS/TCP spoofing
    (NodeMaven has none), a self-hosted macOS UK exit (out of scope), or a
    userspace TCP stack ON the exit host. RUNBOOK §13e + 7 SOURCES run-38
    rows (scrapfly, FoxIO re-confirm, uTLS secondary trio, Surge http manual,
    PROTOCOL,STUN rule, user transcript, run-38 audit).
60. DONE (run 38; docs-only, no code changed; checks green on the slice-58
    tree: 393/0, clippy/fmt clean) — "Mullvad didn't connect in Surge"
    diagnosis: tool side healthy ([1/4] handshake + [2/4] tunnel DNS passed);
    run-1 doctor --network found NO Surge listener, run 2 did → PROBABLE
    profile not reloaded/set active (or an old device key from a prior
    setup); congested Oslo relay secondary. RUNBOOK §9 +2 symptom rows +
    a labelled diagnosis paragraph; TEST_PLAN header 393 + new step N
    (macOS test fix, stale-pin fall-through, Thunderbird, full --proxy /
    HTTP mode, sticky rotate, Multilogin, HTTP-mode WebRTC) + run-38
    unverified items.
61. DONE (run 38; final write-up, last slice) — RUNBOOK §9 diagnosis rows +
    §13e library verdict + §14 (full --proxy / HTTP mode / Thunderbird /
    sticky rotate); TEST_PLAN header 393 + step N + run-38 unverified items;
    CHANGELOG "Run 38"; FINAL.md rewritten for run 38; SOURCES run-38 rows +
    final audit row; STATE (this commit). Checks green on the final tree:
    build OK, 393/0, clippy -D warnings exit 0, fmt exit 0 (stable 1.101.0);
    no code changed since slice 58. NO binary deliverable (user builds on
    macOS); exact commands in FINAL.md + the chat reply. PROJECT COMPLETE.
62. DONE (run 39; docs-only reconciliation demanded by LAST_RUN 2027-01-01;
    checks green on the unchanged code: build OK, 393/0, clippy -D warnings
    exit 0, fmt exit 0, stable 1.101.0) — resolved the stale/conflicting md
    notes: removed the duplicate A–M USER-actions paragraph in NEXT ACTION
    (a run-37 leftover contradicting the current A–N/393); corrected the
    "password still in LAST_RUN" wording in STATE + FINAL (the CURRENT
    LAST_RUN.md is clean after the user's f079193 replacement — 0 credential
    tokens verified; the NodeMaven password + Mullvad account remain in git
    HISTORY only → rotate + purge stay USER actions); added a run-39 SOURCES
    audit row (the run-38 row kept as a dated record) + a FINAL run-39
    addendum. No code changed since slice 58. Files: HANDOFF/STATE.md,
    HANDOFF/FINAL.md, HANDOFF/SOURCES.md.

## NEXT ACTION

PROJECT COMPLETE (run 39, slice 62 reconciliation; code unchanged since
slice 58 / run 38). All slices 1–62 DONE; checks green on the final tree
(build OK, 393/0, clippy -D warnings clean, fmt clean, stable 1.101.0).
Nothing left for the agent unless the user reopens with new field results.
Outstanding USER actions: macOS build + TEST_PLAN A–N (expect 393 on macOS
too — the field's failing install test is fixed), RUNBOOK §12b checklist,
NodeMaven dashboard "Enable UDP support" toggle, credential rotation +
history purge. The CURRENT LAST_RUN.md is clean (the user replaced it in
f079193 with a 230-byte note); the NodeMaven password + Mullvad account
remain only in git HISTORY (earlier LAST_RUN versions) — rotate both, then
purge history (the run-38 "scrub" commit 04b94e1 was EMPTY). Exact
pull/build/install/run commands (incl. the full --proxy HTTP form) are in
FINAL.md.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 39: fresh sandbox — rustup stable 1.101.0; cc + pgrep present. Unchecked
range HANDOFF-only (user LAST_RUN replacement f079193, a clean 230-byte
note); code identical to run 38. Baseline re-run green BEFORE any change
(build OK, 393/0, clippy -D warnings exit 0, fmt exit 0). Docs-only
reconciliation (slice 62); no code changed.
Run 38: fresh sandbox — rustup stable 1.101.0; cc + pgrep present; 8 GB /
4 cores. Unchecked range HANDOFF-only (user LAST_RUN rewrite + an empty
"scrub" commit); code identical to run 37. Baseline re-run green BEFORE
any change (build OK, 377/0, clippy/fmt exit 0). macOS-only field bugs
verified by code read; their live proof is in TEST_PLAN. Slice 55 landed:
379/0 (+2 UDP tests); slice 56: 380/0 (+1); slice 57: 391/0 (+11);
slice 58: 393/0 (+2), clippy/fmt clean.
Run 37: fresh sandbox — rustup stable 1.101.0; cc + pgrep present; 8 GB /
4 cores. No unchecked work (HEAD = the slice-53 done commit); all checks
re-run green on the final tree (build OK, 377/0, clippy/fmt exit 0).
Run 36: fresh sandbox — rustup stable 1.101.0; cc + pgrep present; 8 GB /
4 cores. Unchecked tree baseline: build OK, 373/0, clippy clean, fmt
FAILED (7 diffs) → rustfmt fix 1d76cdf + two bug fixes (be898e7/c32d353/
a6d3207) → all checks re-run green (377/0). Slice 51 done commit landed.
Run 35: fresh sandbox — rustup stable 1.101.0; cc + pgrep present; 8 GB /
4 cores. Unchecked tree: build OK, 354/0, clippy clean, fmt FAILED (3
diffs) → rustfmt fix 8cf1348 → all checks re-run green (354/0). Slice 50
done commit landed.
Run 34: fresh sandbox — cc + pgrep present, 8 GB RAM / 4 cores; rustup
stable installing at audit time; baseline results recorded with the
slice-50 checks. Unchecked range HANDOFF-only (no code to repair).
Run 33: fresh sandbox — toolchain installed via rustup (stable 1.101.0);
cc + pgrep present; 8 GB RAM / 4 cores; baseline green on the unchecked
tree (build OK, 341/0, clippy/fmt clean) BEFORE any change.
Run 32: fresh sandbox — toolchain installed via rustup (stable 1.101.0);
cc + pgrep present; baseline green on the unchecked tree (build OK,
341/0, clippy/fmt clean) BEFORE any change; LAST_RUN's 341/0 claim
CONFIRMED; slice-45 done commit landed.
Run 31: fresh sandbox — toolchain installed via rustup (stable 1.101.0);
baseline green on the unchecked tree (330/0, clippy/fmt clean) before any
change; slice-45 code confirmed ABSENT at that run's start (run-30
chat-only loss); the run-31 session then pushed the code itself.
Run 30: fresh sandbox — toolchain installed via rustup (stable 1.101.0);
baseline green on the unchecked tree (318/0, clippy/fmt clean) before any
change; slice 43 done commit landed. Slice 44 landed: 330/0 (+12),
clippy/fmt clean (one rustfmt-only fix commit on the new tests). Run 29: fresh sandbox — toolchain
installed via rustup (stable 1.101.0); baseline green on the unchecked
tree (306/0, clippy/fmt clean) before any change. Run 28: fresh sandbox — toolchain reinstalled via rustup (stable
1.101.0); baseline green on the unchecked tree (296/0, clippy/fmt clean)
before any change. Slice 42 landed: 306/0 (+10), clippy/fmt clean. Run 27: baseline green at session start (296 tests / 0 failed,
clippy/fmt clean, stable 1.101.0); unchecked range was the user's LAST_RUN
field transcript only. cc + pgrep + toolchain already present from run 26.
Run 26: baseline 296/0 green; unchecked range was slice-40 docs + the
user's LAST_RUN paste update. No code changed (docs-only final write-up).
Run 25: baseline 293/0 green; slice 39 landed: 296 tests / 0 failed (+3),
clippy/fmt clean; live hijack rehearsal + honest-answer smoke both correct.
Run 24: baseline 288/0 green; slice 38 landed: 293/0 (+5), clippy/fmt clean.
Run 23: baseline 278/0 green; slice 36 landed: 288/0 (+10).
Run 22: baseline 255/0 green. Sandbox needs `apt-get install -y procps`
(pgrep) AND a C linker (`build-essential`) if missing, else one Linux-only
test fails and rustc has no `cc`. 1 GB RAM sandboxes: release builds can OOM
silently — re-run or CARGO_BUILD_JOBS=1. Runs 18–21: baselines re-run green
at each session start; slice 32 landed 255/0 (+8).
macOS-only behavior (launchd, pgrep against real Mullvad, Surge, live
filtering) cannot run here; steps in HANDOFF/TEST_PLAN.md.

## Notes

- Run 38, RESEARCH FINDINGS (rows land with slice 59; labels per PROTOCOL):
  (a) CONFIRMED (scrapfly TCP/IP-fingerprint guide, Oct 2026 + FoxIO JA4T):
      a forward proxy TERMINATES the client TCP connection and opens a new
      one from its own machine; the target sees the EXIT's SYN, never the
      client's. "curl-impersonate fixes TLS, not TCP … it can't rewrite the
      SYN packet your kernel sends." uTLS/curl_cffi/tls-impersonate-proxy
      shape the ClientHello (JA3/JA4) only. macOS clean-path signature:
      TTL 64, window 65535, options M,N,W,N,N,T,S,E,E (vs Linux
      M,S,T,N,W, window 29200). NO client-side library changes the JA4T a
      site sees through a residential SOCKS5/HTTP exit. The only levers:
      provider-side OS/TCP spoofing on the exit host (NodeMaven documents
      no OS targeting — slice 52), or a self-hosted macOS exit on a UK
      residential line (out of scope). Demand 2 answer = slice 52 verdict,
      re-confirmed with library specifics; not a tool bug.
  (b) CONFIRMED (Surge manual policies/http.html): `http` and `https`
      proxy types DO NOT support UDP relay; only `h2-connect` does
      (opt-in udp-relay, RFC 9298 CONNECT-UDP, Mac 6.9.0+). HTTP proxy
      line: `Name = http, host, port, username, password[, params]`,
      underlying-proxy accepted. → HTTP mode needs a SOCKS5 sibling for
      UDP.
  (c) CONFIRMED (Surge manual rules/protocol-and-network.html):
      `PROTOCOL,STUN` matches STUN packets specifically → route WebRTC
      STUN to the SOCKS5 UDP sibling while TCP rides the http policy.
  (d) User's own transcript CONFIRMS HTTP(8080) and SOCKS5(1080) with the
      SAME username give the SAME exit IP (47.157.209.140) — the sibling
      design holds. Field [4/4] run 2: UDP exit 109.145.53.80 ≠ TCP exit
      86.140.185.233 but BOTH GB/BT (sticky substitution / separate UDP
      pool — expected, warned, not a failure).
- Run 36, slice-52 RESEARCH FINDINGS (rows land with slice 52; labels per
  protocol):
  * "linux/android" on ips.al/tls — CONFIRMED mechanism: the site's OS
    guess is **JA4T (TCP SYN**: window size, option order, MSS, window
    scale**)**, NOT the TLS fingerprint. The site's own docs: "The
    operating system sets them, so behind a proxy you see the proxy
    server's OS"; its FAQ names a TCP-OS/UA mismatch as a proxy signal.
    The TLS client guess shows "Chromium" (correct). The user reading the
    TCP line as a TLS verdict is PROBABLE (the page labels it "TCP OS
    guess").
  * The chain CANNOT alter the ClientHello — CONFIRMED: SOCKS5, WireGuard
    and the udp2tcp shim carry bytes; TLS is end-to-end. Chrome's BoringSSL
    hello is near-identical across OSes anyway (browser homogenization), so
    TLS carries no reliable OS signal for Chrome. Only Surge MITM
    re-originates TLS (with Surge's own stack), and ONLY for hostnames in
    the user's [MITM] list — the tool preserves but never renders MITM.
    Guidance: keep MITM OFF (at least for fingerprint-test hostnames) so
    the genuine Chrome fingerprint survives.
  * The final TCP SYN to a site is opened by the NodeMaven residential
    exit peer (residential pools are full of Android phones/Linux boxes)
    — CONFIRMED proxy mechanism (FoxIO: "When a device is connected
    through a Proxy, the TCP fingerprint of the proxy is seen on the
    server side, not the client"), PROBABLE device attribution.
  * A macOS-looking TCP fingerprint is NOT achievable with a residential
    SOCKS5 exit: the exit opens its own TCP connection; NodeMaven has no
    OS targeting (SDK params fixed, SOURCES run-24 row). A pure IP-layer
    VPN (Mullvad alone) preserves the Mac's own SYN (only MSS shrinks) but
    loses the UK residential IP — defeats the purpose. The site's RTT-gap
    check (TCP RTT ends at the proxy exit, TLS RTT end-to-end) flags ANY
    multi-hop chain regardless of OS match. Honest answer: accept the
    mismatch; it is inherent to residential proxies, not a tool bug, and
    "fixing" it would require a macOS exit on a UK residential line
    (self-hosted) — out of scope.
- Run 36, whoami WIRE format (SOURCES row landed 29b46a4): TXT pairs are
  SEPARATE character-strings on the wire ("ip" then "<addr>"); Google's
  DoH JSON concatenates them, which is why run 35's JSON-only check
  mis-confirmed the format. The OpenDNS A fallback would have masked the
  parser bug in the field (probe still passes, but via the fallback).
  Lesson: confirm wire formats on the WIRE, not through a transforming API.
- Run 36, BND-unspecified routing bug: RFC 1928 allows BND.ADDR 0.0.0.0 =
  "same host as the TCP connection". Through the ConnectForwarder the TCP
  peer is 127.0.0.1 — substituting it sent the probe's datagrams to the
  forwarder's TCP port over UDP (nowhere). check() now re-pins to
  nm.host_ips; without a pin the probe reports an actionable Other
  ("re-run setup so the [Host] pin exists") instead of a misleading
  NoAnswer. NodeMaven's actual BND behavior stays UNVERIFIED until the
  live TEST_PLAN step.
- Run 35, slice-51 DESIGN refinement (why NOT Surge's SOCKS5 inbound):
  Surge rule-matches the FIRST datagram's destination for inbound UDP
  ASSOCIATE (SOURCES run-33 udp.html row); the probe process is surgechain,
  not Chrome, so it would match FINAL,Mullvad and measure MULLVAD's UDP
  exit (Norway) — a permanent false mismatch vs the UK TCP exit. Instead:
  the TCP control connection rides the existing ConnectForwarder (Surge
  6152 → FINAL,Mullvad → gate), and the UDP datagrams to the returned BND
  address ride the VIF (FINAL,Mullvad) when Enhanced Mode is ON — same
  Mullvad exit as the control connection, so a source-IP association check
  at NodeMaven holds. Enhanced Mode OFF → datagrams go direct from the
  real IP → probable source-mismatch drop → NoAnswer guidance names
  Enhanced Mode. Surge down → bootstrap direct (labeled). No profile
  change needed. NodeMaven's actual source-validation behavior is
  UNVERIFIED until the live TEST_PLAN step.
- Run 35, whoami CONFIRMED live (DoH JSON, both 8.8.8.8 and dns.google):
  TXT whoami.ds.akahelp.net returns single character-strings "ip<addr>" /
  "ns<resolver>" / "ecs<subnet>" — NO space after "ip". CORRECTED run 36:
  that is the DoH JSON CONCATENATED view; on the WIRE the pairs are
  separate character-strings ("ip" then "<addr>") — see the run-36 note
  and SOURCES row. The "ip" record is the source IP of the DNS query =
  NodeMaven's residential UDP peer = the WebRTC srflx candidate. Fallback:
  A myip.opendns.com @208.67.222.222 (OpenDNS echoes the client IP as the
  A record; mechanism CONFIRMED live run 36; behavior through the chain
  UNVERIFIED until TEST_PLAN).
- Run 33, slice-49 DIAGNOSIS (rows in SOURCES.md; labels per protocol):
  * DNS-leak test shows NORWAY — CONFIRMED mechanism: [General]
    dns-server = 10.64.0.1 is Mullvad's in-tunnel resolver; its queries
    egress at the MULLVAD RELAY (Norway/Oslo), not at the residential
    exit. dnsleaktest-style sites show the RESOLVER's egress, so UK web
    IP + Norway resolver is exactly what the current profile produces.
  * WebRTC srflx shows NORWAY — PROBABLE: STUN UDP that does NOT ride
    NodeMaven (non-Chrome browser/process-rule miss, or udp-relay=false
    per old RUNBOOK §6 advice, or NodeMaven UDP ASSOCIATE rejected) ends
    at FINAL,Mullvad (UDP-capable) → egress Mullvad Norway.
  * WebRTC/DNS shows REAL IP — PROBABLE paths: Enhanced Mode OFF (system
    proxy carries no UDP → STUN goes direct); ipv6-vif disabled (default)
    → raw IPv6 bypasses the VIF entirely on dual-stack networks;
    udp-policy-not-supported-behaviour=DIRECT (user/older Surge).
    Which one fired in the field is UNVERIFIED until TEST_PLAN runs.
  * USA result — PROBABLE: browser Secure DNS/DoH (Chrome/Brave/Edge) or
    Firefox default Cloudflare DoH adds a second resolver; Mullvad's own
    leak guide names this as the classic cause; Cloudflare/Google anycast
    egress is often geo-located USA. NodeMaven UDP exit differing from
    the TCP exit is a second candidate (UNVERIFIED). The quality filter
    (-filter-medium) does NOT relax country targeting (CONFIRMED) → not
    the cause.
  * DIFFERENT UK IP — CONFIRMED mechanism: NodeMaven sticky substitutes
    a NEW IP from the SAME location when the peer goes offline; a new
    -sid- (every setup/rotate mints one) also changes the IP. Expected
    provider behavior, not a tool bug; the tool can DETECT it (compare
    exit IPs) but cannot prevent peer drop.
- Run 33, slice-50 FIX DESIGN (keeps WebRTC fully ON — no browser
  hardening, no STUN blocking): route DNS and WebRTC UDP through the
  SAME residential exit.
  (a) [General] managed additions: udp-policy-not-supported-behaviour =
      REJECT (explicit, never DIRECT); hijack-dns = *:53 (hardcoded
      resolvers get fake-IP answers → resolved through the chain);
      encrypted-dns-server = https://8.8.8.8/dns-query + encrypted-dns-
      follow-outbound-mode = true (DoH rides the rules → UK exit;
      IP-literal URL = no bootstrap hostname); icmp-forwarding = false
      (no direct-ICMP leak); ipv6-vif = auto (capture raw v6 into the
      chain instead of bypassing). dns-server stays 10.64.0.1 (now only
      connectivity-test/bootstrap — tunnel, no local leak); ipv6 stays
      false.
  (b) [Rule] managed addition: PROTOCOL,DOH,<NodeMaven> before FINAL.
  (c) [Host] managed block: gate.nodemaven.com = <A records> pinned at
      render time — REQUIRED: Surge falls back to DIRECT for encrypted
      DNS whose proxy policy server is a domain (loop guard). Resolve
      via the tool's trusted DoH view; omit + warn if unresolvable.
  (d) NodeMaven dashboard "Enable UDP support" (Residential + SOCKS5) =
      USER action, documented; with it ON, the existing udp-relay=true
      carries STUN UDP via NodeMaven (underlying Mullvad) → srflx = UK
      residential IP. The tool cannot toggle the dashboard.
  (e) Opt-out --no-leak-guard (persisted like dns_fallback) restores the
      pre-slice-50 General/Rule/Host rendering for hostile-network
      debugging.
  Residual honesty: DoH via UK exit makes the resolver SEE a UK client;
  Google/Cloudflare anycast egress geo-location is PROBABLE UK, not
  guaranteed — TEST_PLAN must verify on the Mac. Browser Secure DNS, if
  left ON, also rides NodeMaven (PROCESS-NAME rule) so its resolver also
  sees a UK client.
- Run 32: fifth cut-off, first time the CODE survived — run 31 pushed
  six wip commits (forwarder, routing, all tests) and died before the
  checks/done commit/SOURCES rows. LAST_RUN's "341/0, CLIPPY=0, FMT=0"
  was re-run here and CONFIRMED before trusting it (protocol: chat is
  not evidence). The slice-46 research was chat-only again; re-fetched
  the primary sources once this run (rows land with slice 46).
- Run 31: LAST_RUN says the run-30 session was cut off "appending the
  forwarder integration tests to tests/socks5.rs" — nothing was pushed
  (grep: no ConnectForwarder/nm_check_routed in the tree). Chat is not
  evidence; slice 45 is implemented from scratch this run.
- Run 30, slice-45 research (confirmed; SOURCES row landed run 32):
  reqwest attaches ONE proxy per client and cannot chain them
  (seanmonstar/reqwest#2947, still open).
  SOCKS5-over-HTTP-CONNECT chaining must be built by hand: a local
  TcpListener that, per connection, sends `CONNECT host:port` to Surge's
  6152 listener and pipes bytes on a 2xx. The data plane already chains
  correctly (Surge NodeMaven underlying-proxy=Mullvad); only the tool's
  OWN probes dial NodeMaven directly. Record the row in SOURCES.md with
  the slice-45 commit.
- Run 30: the cut-off pattern again — run 29's chat claimed "318/0, marking
  DONE" but no done commit exists; the CODE was pushed (wip), so only the
  verification + STATE update were lost. Re-ran all checks here before
  trusting the claim (protocol: chat is not evidence).
- Run 29: LAST_RUN.md was EMPTIED by the user (dff1e6d). Treated as
  user-owned: not edited, not restored. The previous content is in git
  (27d1849) and its demands are slices 43–47; nothing new to add.
- Run 28, slice-42 root cause chain (confirmed by tests, probable in the
  field): legacy takeover emitted NESTED managed opens (Rule block inside
  the WireGuard region) → Surge re-saved/mangled the file → a closing
  marker dropped → old strip either dead-ended ("unterminated", the field
  error) or silently swallowed user lines (mid-file drop) → relay had
  already saved state.json, so the shim restarted onto a relay the profile
  did not have → "not connecting at all". Fixed at all three layers
  (emit strictly alternating blocks; refuse/recover on corruption;
  rewrite-before-save). The field profile itself is still corrupt on the
  user's Mac: the next relay/doctor --fix recovers it from the newest
  clean .bak-* automatically (TEST_PLAN step L will rehearse this).
- Run 25, toolchain gotcha: `Ipv4Addr::is_shared` (100.64/10) is STILL
  unstable on stable 1.101.0 (E0658, feature `ip`) — is_reserved checks
  CGNAT manually (`octets()[0]==100 && (octets()[1]&0xc0)==0x40`). The
  other v4 predicates used (is_private/is_loopback/is_link_local/
  is_unspecified/is_broadcast/is_documentation) are stable. v6 ULA/link-
  local/doc are checked on segments() for the same reason.
- Run 25, smoke evidence (sandbox, /etc/hosts restored after): poisoned
  10.10.34.36 → DNS line "!! RESERVED/PRIVATE", hijack explanation, trusted
  DoH 45.83.223.193 (TTL 60) probed TCP 169 ms / HTTPS 206, verdict POISONED
  DNS (reserved wording), doctor rc=2 (no route — expected, no NodeMaven
  creds in the smoke state dir); honest → no flag, Works, rc=0. The
  no-trusted-view guard itself is pinned by unit tests (DoH cannot be
  blocked selectively here).
- Run 25: LAST_RUN's device-check claim audited (see run-25 audit) — current
  code is correct for an empty account; no slice needed. Slice 39 design
  (from the cut-off session's wip commit): net::health::is_reserved (an
  address a PUBLIC API name can never legitimately resolve to: RFC1918,
  loopback, link-local, CGNAT, unspecified/broadcast, TEST-NET; v6 ULA/
  link-local/loopback/doc), Resolved::summary flags it, verdict() returns
  PoisonedDns for an ALL-reserved system answer with dead TCP even with NO
  trusted DoH view, deep_probe prints the hijack explanation + next steps
  (/etc/hosts check, NodeMaven socks5h bypasses local DNS).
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