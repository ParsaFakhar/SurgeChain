# FINAL — SurgeChain 2.3.0, runs 26–32 (2026-12-29, completed in run 32)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Runs 26–32 (this final phase; detail in CHANGELOG.md "Run 26–32"):

- Slice 41 — run-27 session audit: the unchecked range was the user's
  524-line field transcript (2026-12-28T22:28) only; baseline 296/0 green.
  It CONFIRMED slices 38/39 work live (install overwrote the PATH-shadowing
  copy; the reserved-answer verdict printed POISONED DNS) and that setup
  SUCCEEDED via the NodeMaven retry (device slots 4/5 — contradicting the
  old "no device" claim — relay no-osl-wg-101, handshake 172 ms, UK/BT exit
  in Surge Enhanced mode). Five new demands → slices 42–46.
- Slice 42 — relay/profile robustness (the "not connecting at all" bug),
  three layers: (a) `commit_conf_then_state` rewrites the profile BEFORE
  saving state.json (relay AND rotate) — a failed rewrite leaves state +
  profile + shim on the OLD relay; (b) `write_profile` rebuilds from the
  newest balanced `.bak-*` backup when the live managed block is corrupt
  (the field's "unterminated … refusing to rewrite" dead-end), backing up
  the corrupted file first; (c) ROOT CAUSE: legacy takeover emitted NESTED
  managed opens (Rule block inside the WireGuard region — `next_header`
  counted the region's internal header as a user boundary); Surge
  re-saving such a file is the plausible source of the dropped marker.
  `next_header` now ignores headers inside managed regions;
  `strip_managed` refuses nested opens and requires strict open/close
  alternation (the old parser silently ATE user lines on a mid-file drop).
  Tests 296 → 306 (+10).
- Slice 43 — saved account + API fallback for read commands: `devices`
  prompted for the account although setup saved it, then died on a bare
  direct dial. `account_or_ask` (flag/env → state.json → config.json →
  prompt LAST), `nm_proxy_from_dir`, `api_client` (explicit --api-proxy
  alone, else cheap probe per route, first 2xx wins, block page = next
  route), `locations` cache fallback. Tests 306 → 318 (+12).
- Slice 44 — Mullvad server rotation: a bare `surgechain relay` lands on
  ANOTHER server in the SAME location (`pick_relay_avoiding`); explicit
  hostname wins; single-relay location widens to the COUNTRY (warned);
  single-relay country keeps the current server (warned); country/city
  change stays `--mullvad-location`; relay() got the outer cache catch.
  Tests 318 → 330 (+12).
- Slice 45 — NodeMaven only through Mullvad (user demand 2026-12-28):
  reqwest cannot chain proxies (seanmonstar/reqwest#2947, open) →
  `net::ConnectForwarder` (local listener → `CONNECT host:port` via Surge
  6152 → pipe; 2xx-only; non-2xx/dead upstream closes the client so
  reqwest sees a transport failure, never a fake tunnel; stop-on-drop).
  `nm_check_routed[_with_target]`: Surge up → the socks5h check rides the
  forwarder (exits via Mullvad like the data plane); Ok/Auth FINAL (a
  refused password is never retried directly); transport failure or no
  listener → DIRECT dial labeled "bootstrap path". Wired into setup
  preflight, verify [3/3] (relabel "through Mullvad when Surge is up"),
  rotate post-check, config init. `trusted_doh_view` Surge-first;
  `api_client`/`api_relays` order direct → Surge → NodeMaven (bootstrap
  labeled); doctor --network adds "Surge 6152 (via Mullvad)" + "NodeMaven
  via Mullvad" routes. RUNBOOK §10a/§10e/§10f/§11b. Tests 330 → 341 (+11:
  2 forwarder unit, 3 SOCKS5-over-CONNECT integration, 6 nm_route incl. 2
  binary verify tests — all offline, serialized on the real 6152 port).
- Slice 46 — research + Surge settings checklist (docs): RUNBOOK §12a
  explains the DNS-timeout / near-zero-throughput field report (the
  poor-network notification = TCP handshake >2000 ms + a 2000 ms DNS probe
  to 10.64.0.1, which rides the single shim TCP connection; TCP-over-TCP
  head-of-line blocking + double-retransmission meltdown under Chrome's
  parallel load — WireGuard officially refuses TCP mode; mitigations:
  keep block-quic=adaptive, rotate to a cleaner relay, reduce parallel
  load, opt-in --dns-fallback trade-off). §12b: app ON/OFF/values table
  incl. the DNS section (encrypted-dns-follow-outbound-mode default-DIRECT
  trap, hijack-dns, allow-dns-svcb, vif-lockdown beta, MITM off,
  skip-proxy semantics, port 6152). §12c: 172.20.10.* = Apple hotspot
  (confirmed); the hijacked A+AAAA pair encodes one private IPv4 twice
  (probable DNS64-style translation); the chain is immune by design.
  SOURCES: 8 rows from primary sources (kb FAQ, DNS overview/advanced/
  encrypted, Enhanced Mode, wireguard.com, tailscale#15526, RFC mechanism
  analysis, overview re-fetch).
- Slice 47 — this write-up: RUNBOOK routing updates + §10f; TEST_PLAN
  run-32 header (341) + step L; CHANGELOG runs 26–32; SOURCES final row;
  FINAL.md; STATE.
- Tests: 296 → 306 (42) → 318 (43) → 330 (44) → 341 (45). Run-32 checks
  on Linux (stable 1.101.0, fresh rustup; cc + pgrep present; 8 GB / 4
  cores): release build OK, **341 passed / 0 failed**, clippy
  `-D warnings` exit 0, rustfmt clean — re-run on the final tree (no code
  changes since slice 45). The cut-off run-31 session's LAST_RUN claim
  (341/0, CLIPPY=0, FMT=0) was CONFIRMED by re-running, not trusted.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the
  exact pull/build/install/run commands are in the final chat reply.

Earlier runs (detail in CHANGELOG.md and git): Rust port with security
fixes (2.0.0); saved config + NodeMaven auth fix (2.1.0); API reachability
layers (2.1.1); bridge wait/stop fixes (2.1.4); deployment self-check +
`doctor --fix` (2.2.0); `install` (PATH + agent repoint) + verify/setup
self-heal (2.3.0); setup-FAILURE-path and relay self-heal (run 15);
hostile-network API robustness + honest GUI detection + opt-in
`--dns-fallback` (runs 16–18); connect_timeout + GET send-phase retry +
`probe_api`, deep probe with verdicts, shim late-bind poll, device-slot
auto-evict (runs 20–23); install defeats PATH shadowing + reserved-answer
hijack verdict (runs 24–25).

## Root causes of the field issues

2026-12-28T22:28 transcript (runs 27–32):

1. **"error: unterminated surgechain managed block … refusing to
   rewrite", then "not connecting at all"** (relay to
   Netherlands/Amsterdam). Confirmed root-cause chain: legacy takeover
   emitted NESTED managed opens → Surge re-saved/mangled the file → a
   closing marker dropped → the old parser dead-ended (or silently ate
   user lines) → relay had ALREADY saved state.json, so the shim
   restarted onto a relay the profile never got → broken chain. Fixed at
   all three layers (slice 42). The field profile itself is STILL corrupt
   on the user's Mac: the next `relay`/`doctor --fix` recovers it from the
   newest clean `.bak-*` automatically (TEST_PLAN L.6 rehearses this).
   CONFIRMED by tests; the Surge-re-save step is PROBABLE (not observed).
2. **`devices` prompts for the account and dies (Connection refused).**
   It never loaded the saved account and had no fallback. Slice 43:
   account_or_ask + per-route probe (direct → Surge → NodeMaven).
   CONFIRMED in code + offline binary tests; live route-switching is
   TEST_PLAN L.4.
3. **Server rotation wanted** ("rotating on Norway/Oslo on another
   server, or … an argument to even change the country"). Slice 44:
   bare relay avoids the current hostname; --mullvad-location changes
   country/city. CONFIRMED (12 tests).
4. **"we should never directly connect to nodemaven, only through
   Mullvad".** The data plane always chained correctly (Surge
   underlying-proxy=Mullvad); the tool's OWN probes (setup preflight,
   verify [3/3], rotate post-check, config init, doctor/DoH) dialed
   NodeMaven DIRECTLY. Slice 45 routes them through Surge's 6152 listener
   via the hand-built CONNECT forwarder. The bootstrap paradox (first
   setup has no tunnel) has no solution but a labeled direct dial —
   documented, not hidden (RUNBOOK §10f). CONFIRMED offline; live proof
   TEST_PLAN L.1–L.5.
5. **DNS timeout 10.64.0.1:53 / near-zero throughput under Chrome load.**
   NOT a code bug: 10.64.0.1 is Mullvad's in-tunnel resolver, reachable
   only through the single shim TCP connection; under load TCP-over-TCP
   head-of-line blocking stalls handshakes AND the DNS probe past Surge's
   2000 ms thresholds → the poor-network notification. WireGuard
   officially refuses TCP mode; the shim is the price of UDP-blocked
   networks. Mitigations + the full app settings checklist: RUNBOOK §12.
   The network is an iPhone hotspot (172.20.10.*, CONFIRMED range); the
   hijacked answers (A 10.10.34.35 + AAAA spelling the same octets) are
   PROBABLE DNS64-style translation/hijack — the chain bypasses local DNS
   entirely (socks5h + tunnel DNS + relay-by-IP).
6. **Security statement** ("credentials are fake, auto-replaced with mock
   data during push"): user statement, UNVERIFIED here; the NodeMaven
   password string still looks real. Rotation + history purge remain
   user actions (below). Agent files/replies use placeholders only.

Earlier transcripts (runs 13–25, re-audited): PATH shadowing (slice 38,
CONFIRMED live by this transcript), hijacked reserved answer (slice 39,
CONFIRMED live), service self-heal, stale deployed binary (`cp` over a
running signed binary → SIGKILL; use `install`), 753 KB relay-list body
timeout (90 s + retry + cache), `pgrep -f` matching the root daemon (now
`pgrep -x`), CONNECT-phase timeouts, SEND-phase GET retry, deep-probe
verdicts, shim late-bind race, full-device-account auto-evict.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above (read in the diffs + tests); 341 tests
  / clippy / fmt on Linux 1.101.0 (run 32, final tree); the forwarder's
  2xx-only/stop-on-drop/no-fake-tunnel behavior (unit + integration
  tests); Ok/Auth-final and the bootstrap/transport labels (offline
  binary tests on a fake Surge at the real 6152); the nested-open root
  cause and strict-alternation parser (tests); reqwest one-proxy limit
  (#2947 open, re-checked); Surge DNS/fake-IP/encrypted-DNS/VIF semantics
  and the 2000 ms notification mechanism (official manual + kb);
  172.20.10.* = Apple hotspot (tailscale#15526); slices 38/39 working
  live (the field transcript itself).
- PROBABLE: the Surge-re-save step that dropped the field profile's
  closing marker; the DNS64/NAT64 attribution of the hijacked answers
  (the octet-per-group embedding is non-standard RFC 6052); every
  launchctl interaction on real macOS; the routed check through the REAL
  Surge listener + Mullvad leg (the sandbox used fakes); the §12
  checklist values on the user's Surge version.
- UNVERIFIED: live Auth-final / transport-fallback / bootstrap labels on
  the Mac (TEST_PLAN L); the corrupt-profile rebuild from a REAL
  Surge-mangled file; real hostile-network filtering and throughput; the
  "credentials are auto-mocked on push" claim; which hijack source
  (hosts vs router/ISP vs carrier DNS64) is active there.

## Problems found, still open

- SECURITY (user action required): credentials remain in git HISTORY of
  this PUBLIC repo. The 2026-12-26 transcript (commit 35ca652) has no
  mock statement and the values look REAL — treat the Mullvad account
  number and NodeMaven password in it as EXPOSED: rotate both, then
  purge history with `git filter-repo`/BFG (the protocol forbids the
  agent rewriting history). Later "credentials are fake" statements are
  unverified; the safe action is still rotate + purge. Agent
  files/replies use placeholders only.
- The hijack itself is NOT fixed by the code: slices 39/45/46 name it and
  route around it. The user must remove any `/etc/hosts` entry or accept
  the poisoned local resolver; the chain bypasses it by design.
  `--dns-fallback` stays opt-in (ISP sees queries; a poisoned NXDOMAIN
  could win).
- The bootstrap exception is permanent: the FIRST setup (no tunnel yet)
  must dial NodeMaven directly to check credentials — the paradox has no
  other solution. It is labeled in every log line and RUNBOOK §10f, and
  disappears once Surge is up.
- Surge's listener port is hardcoded 127.0.0.1:6152: a custom Surge HTTP
  port silently disables every Surge route (checklist §12b says keep the
  default).
- Auto-evict trade-off (slice 36): "newest not used here" can be a device
  another of the user's machines registered most recently; the warning
  names the victim; `--no-auto-evict` / `--evict <id> --yes` give control
  back.
- Design limit: one TCP connection multiplexes every WireGuard datagram —
  TCP head-of-line blocking + meltdown under load are inherent (RUNBOOK
  §10b/§12a); protocol-level shaping cannot be beaten by flags.
  LWO/QUIC/Shadowsocks are the Mullvad APP's obfuscation, not the shim's.
- The field profile on the Mac is still corrupt until the next
  relay/doctor --fix recovers it (slice 42 recovery; TEST_PLAN L.6).
- Process lesson (fifth cut-off, first with surviving code): run 31
  pushed all slice-45 code + tests but died before checks/done/SOURCES;
  run 32 re-ran everything and landed the done commit. Runs 22/30 lost
  chat-only edits entirely. Git is the evidence; every slice step is
  pushed before the next one.

## Sources

HANDOFF/SOURCES.md: NodeMaven SDK + auth docs, tcp(7)/tcp_wmem, rustup,
launchctl/launchd.plist, Mullvad postinstall + issue #4215 + restrictive-
locations help, Surge DNS manual (overview/dns-server/advanced/encrypted),
Surge kb FAQ (DNS-hijack failure, 2000 ms notification, QUIC meltdown,
VIF conflicts, skip-proxy, Managed profiles), Surge Enhanced Mode +
vif-lockdown, wireguard.com known-limitations (TCP mode), tailscale
#15526 (hotspot range), RFC 6052/6147 mechanism + the octet-embedding
analysis, live relay-list + DNS/DoH/Range measurements, macOS SYN-timeout
article + canboat errno, reqwest#2947 (one proxy per client, open),
dscacheutil(1), field transcripts, run-19/23/25/26/32 audits, LAST_RUN
design pastes, `is_shared` E0658 on stable 1.101.0, the live hijack
rehearsal.

## Everything still untested

HANDOFF/TEST_PLAN.md A–L: A setup-failure self-heal on real launchd, B
relay install/restart with a live API, C install/PATH on the Mac, D the
full suite on macOS (expect 341), E live chain smoke, F macOS DNS
diagnostics, G --dns-fallback live in Surge, H real GUI-vs-daemon + cache
fallback, I the deep probe on the user's network, J the live auto-evict
DELETE/POST sequence, K the run-24/25 fixes (PATH-shadow override,
reserved-answer verdict on the REAL resolver, empty-account registration,
live relay fetch + handshake), L the run-31/32 fixes (routed NodeMaven
check through real Surge + Mullvad, Auth-final, bootstrap/transport
labels, Surge-first doctor/devices routes, corrupt-profile recovery
rehearsal). Real hostile-network filtering and throughput are measurable
only on the user's network.

## Deliverable

Per LAST_RUN.md: no binary — the user builds on macOS himself. `main`
builds clean (Linux-verified; macOS steps in TEST_PLAN C/D); the exact
pull/build/install/run commands with credential placeholders are in the
final chat reply.
