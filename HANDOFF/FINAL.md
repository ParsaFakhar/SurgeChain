# FINAL — SurgeChain 2.3.0, runs 33–36 (2026-12-29, completed in run 36)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Runs 33–36 (this final phase; detail in CHANGELOG.md "Run 33–36"):

- Slice 48 — run-33 session audit: the unchecked range was the user's
  LAST_RUN rewrite only (two new demands); baseline 341/0 green before
  any change.
- Slice 49 — leak-path research (research-only): 12 SOURCES rows from
  primary sources (Surge udp/socks5/general/encrypted-dns/dns-overview
  manuals, NodeMaven UDP/sticky/filter docs, Mullvad dns-leaks guide,
  dnsleaktest mechanism, WebRTC candidate semantics). Diagnosis labelled
  confirmed/probable/unverified (below); fix design (a)–(e) keeps WebRTC
  fully ON — route, never block.
- Slice 50 — the leak-guard profile rendering (default ON): [General]
  `udp-policy-not-supported-behaviour=REJECT`, `hijack-dns=*:53`,
  `encrypted-dns-server=https://8.8.8.8/dns-query` +
  `encrypted-dns-follow-outbound-mode=true`, `icmp-forwarding=false`,
  `ipv6-vif=auto` (dns-server stays 10.64.0.1, ipv6 stays false);
  [Rule] `PROTOCOL,DOH,<NodeMaven>` before FINAL; [Host]
  `gate.nodemaven.com` pin resolved at setup via trusted DoH (Surge →
  NodeMaven socks5h → direct; reserved answers rejected; omit + warn when
  unresolvable), persisted as `nodemaven.host_ips`, rotate/relay keep it.
  `--no-leak-guard` opt-out persisted in state AND config (OR-merge,
  describe, `config init --leak-guard/--no-leak-guard`); dry run stays
  offline (no pin) and says so. Tests 341 → 354 (+13). Code landed in
  run-34 wip; run 35 audited + rustfmt-fixed + checked it (sixth cut-off
  pattern: code survived, verification lost).
- Slice 51 — `verify` **[4/4] UDP-relay check** (the WebRTC path):
  `src/net/udp.rs` SOCKS5 UDP ASSOCIATE (RFC1929 auth, rep-code mapping,
  BND parse) + DNS whoami (TXT `whoami.ds.akahelp.net` @8.8.8.8, fallback
  A `myip.opendns.com` @208.67.222.222) reveals the UDP exit IP = the
  WebRTC srflx candidate. The TCP control rides the ConnectForwarder when
  Surge is up (datagrams ride the VIF in Enhanced Mode — same Mullvad
  exit, so a source-IP association check holds); Surge down → labeled
  bootstrap direct with pinned host_ips. UDP-vs-TCP exit compare + ipinfo
  geo on mismatch (a non-UK UDP exit FAILS verify); dashboard-toggle
  guidance on refusal; `--no-udp-check`; labels renumbered /4. Code
  landed in run-35 wip (373 tests); run 36 audited it (seventh cut-off).
- Slice 51 audit fixes (run 36) — TWO real bugs found by review + live
  measurement, fixed before the done commit: (1) the TXT whoami parser
  missed the WIRE format — the pairs are SEPARATE character-strings
  ("ip" then "<addr>"); run-35's "confirmed" format was Google's DoH JSON
  CONCATENATION, and the OpenDNS A fallback would have silently masked
  the miss. Hexdump from 8.8.8.8/1.1.1.1/208.67.222.222 confirmed the
  split; both forms now parse (+2 unit tests). (2) a 0.0.0.0 BND.ADDR
  ("same host as the TCP connection") through the ConnectForwarder was
  substituted with the forwarder's 127.0.0.1, not the gateway — datagrams
  would go nowhere, surfacing as a misleading NoAnswer. `check()` now
  takes `gateway_ips` and re-pins the relay; no pin + loopback peer = an
  actionable Other naming the [Host] pin (+2 integration tests).
  Tests 373 → 377 (+4).
- Slice 52 — TLS/TCP fingerprint research (research-only, no code):
  ips.al/tls's "linux/android" is the **JA4T TCP OS guess** (SYN window/
  options/MSS/scale) = the residential exit peer's stack, NOT a TLS
  verdict — confirmed by the site's own mechanism text and FoxIO (JA4T's
  author): "When a device is connected through a Proxy, the TCP
  fingerprint of the proxy is seen on the server side, not the client."
  The TLS ClientHello passes end-to-end unchanged (SOCKS5/WG/shim carry
  bytes; Chrome's hello is near-identical across OSes) → the "Chromium"
  guess is correct; keep MITM OFF (Surge re-originates TLS only for
  [MITM] hostnames; the tool preserves but never enables MITM). The
  RTT-gap + MTU checks flag any multi-hop chain regardless of OS. No
  macOS-TCP lever exists with a residential SOCKS5 exit (NodeMaven has no
  OS targeting); UA spoofing refused per the task's no-hardening
  constraint. RUNBOOK §13a–d + 4 SOURCES rows.
- Slice 53 — this write-up: RUNBOOK §12b rows refreshed for the leak
  guard + new §12d + verify labels /4 everywhere; TEST_PLAN run-36 header
  (377) + step M + unverified items; CHANGELOG runs 33–36; SOURCES run-36
  rows (whoami wire format, audit, slice-52 sources, final audit);
  FINAL.md; STATE.
- Tests: 341 → 354 (50) → 373 (51 wip) → 377 (51 audit fixes). Run-36
  checks on Linux (stable 1.101.0, fresh rustup; cc + pgrep present;
  8 GB / 4 cores): release build OK, **377 passed / 0 failed**, clippy
  `-D warnings` exit 0, rustfmt exit 0 — re-run on the final tree (no
  code changes since the slice-51 fixes). Baseline on the unchecked tree
  BEFORE any change: 373/0, clippy clean, fmt FAILED (7 diffs) → fixed.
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
hijack verdict (runs 24–25); relay/profile atomicity + corruption recovery
+ nested-open root cause, saved-account API fallback, same-location server
rotation, NodeMaven-only-through-Mullvad routing (ConnectForwarder),
Surge settings checklist + DNS-timeout meltdown explanation (runs 26–32).

## Root causes of the field issues (2026-12-29 demands)

1. **DNS-leak test shows NORWAY.** CONFIRMED mechanism: `dns-server =
   10.64.0.1` is Mullvad's in-tunnel resolver; its queries egress at the
   MULLVAD RELAY (Norway/Oslo). dnsleaktest-style sites show the
   RESOLVER's egress, so UK web IP + Norway resolver was exactly what the
   old profile produced. Slice 50 routes DoH through the residential exit
   (PROTOCOL,DOH rule + follow-outbound-mode + the [Host] pin that keeps
   it off DIRECT). Residual honesty: the resolver now SEES a UK client;
   Google/Cloudflare anycast egress geo is PROBABLE UK, not guaranteed —
   TEST_PLAN M.3 measures it.
2. **WebRTC shows the REAL IP / NORWAY / USA / a DIFFERENT UK IP —
   inconsistently.** Probable paths, labelled: STUN UDP that misses the
   NodeMaven rule ends at FINAL,Mullvad (Norway); Enhanced Mode OFF or
   ipv6-vif disabled lets UDP/raw-v6 go DIRECT (real IP); browser Secure
   DNS adds a second resolver whose anycast egress is often USA;
   NodeMaven sticky substitution (CONFIRMED provider behavior) explains
   a different UK IP — expected, detected by [4/4]'s exit compare, not
   preventable. Slice 50 closes the direct paths (REJECT, hijack-dns,
   ipv6-vif auto) and routes DoH; the NodeMaven dashboard "Enable UDP
   support" toggle (USER action, OFF by default) lets STUN ride the
   residential exit; slice 51's [4/4] PROVES the UDP path live and
   compares exits. WebRTC stays fully ON — nothing disabled or hardened.
3. **ips.al/tls reports "linux/android" on macOS.** CONFIRMED: that line
   is the JA4T TCP OS guess, not the TLS fingerprint. The final TCP
   connection to the site is opened by the NodeMaven residential exit
   peer (Android/Linux devices common in residential pools — PROBABLE
   attribution), so its kernel's SYN signature is what the site sees.
   The TLS guess reads "Chromium" (correct, end-to-end). NOT a tool bug;
   no profile setting can change it; no macOS-TCP lever exists with a
   residential SOCKS5 exit (RUNBOOK §13). The RTT-gap check flags the
   chain regardless — inherent to any proxy.
4. **Security statement** ("credentials are fake, auto-replaced with mock
   data during push"): user statement, UNVERIFIED here; the NodeMaven
   password string in the public history still looks real. Rotation +
   history purge remain user actions (below). Agent files/replies use
   placeholders only.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above (read in the diffs + tests); 377 tests
  / clippy / fmt on Linux 1.101.0 (run 36, final tree); the whoami WIRE
  format (rdata hexdump from three resolvers) and the OpenDNS A echo
  (live); the DoH-JSON concatenation that masked it in run 35; proxy TCP
  substitution (FoxIO primary + the site's own docs); Surge MITM
  hostname-scoped re-origination (official manual); the leak-guard
  rendering + opt-out persistence + pin merge/strip idempotency (tests);
  the BND re-pin and split-TXT parse (unit + integration tests); the
  sandbox's own UDP-vs-TCP egress difference (live measurement — the
  compare [4/4] performs is meaningful).
- PROBABLE: the residential exit peer's device OS (Android/Linux) as the
  specific source of the field's JA4T reading; Google/Cloudflare anycast
  DoH egress geo-locating UK when queried via the UK exit; the user
  reading the TCP-OS line as a TLS verdict; browser Secure DNS as the
  "USA" resolver; Enhanced-Mode-off / ipv6-vif-off as the real-IP paths.
- UNVERIFIED: NodeMaven's source-IP association check for UDP (does it
  drop datagrams whose source differs from the control connection's
  Mullvad exit?); NodeMaven's actual BND.ADDR behavior (0.0.0.0 vs
  concrete); the live DoH egress geo and WebRTC srflx on the Mac; the
  dashboard toggle's live effect; sticky substitution mid-session; the
  ips.al/tls readings on the user's Mac (§13d expectations); every
  launchctl/Surge interaction on real macOS.

## Problems found, still open

- SECURITY (user action required): credentials remain in git HISTORY of
  this PUBLIC repo. The 2026-12-26 transcript (commit 35ca652) has no
  mock statement and the values look REAL — treat the Mullvad account
  number and NodeMaven password in it as EXPOSED: rotate both, then
  purge history with `git filter-repo`/BFG (the protocol forbids the
  agent rewriting history). Later "credentials are fake" statements are
  unverified; the safe action is still rotate + purge. Agent
  files/replies use placeholders only.
- The NodeMaven dashboard UDP toggle is a USER action the tool cannot
  perform: Residential & Mobile → Proxy Setup → Authentication →
  Residential card → Protocol SOCKS5 → "Enable UDP support". Until it is
  ON, [4/4] reports Refused with the exact path, and the leak guard
  REJECTs WebRTC UDP instead of leaking it (fail-closed, not silent).
- The TCP-OS fingerprint mismatch (macOS UA vs the exit's Linux/Android
  SYN) is INHERENT to residential SOCKS5 proxies — no lever exists short
  of a macOS exit on a UK residential line (self-hosted, out of scope) or
  dropping the residential hop (loses the UK IP). Documented, not
  "fixed"; UA spoofing refused per the task constraints (RUNBOOK §13b).
- DoH anycast geo is not guaranteed UK even via the UK exit (residual
  honesty, RUNBOOK §12d); TEST_PLAN M.3 is the measurement.
- The bootstrap exception is permanent: the FIRST setup (no tunnel yet)
  must dial NodeMaven directly — labeled in every log line and RUNBOOK
  §10f; disappears once Surge is up.
- Surge's listener port is hardcoded 127.0.0.1:6152: a custom Surge HTTP
  port silently disables every Surge route (checklist §12b).
- Auto-evict trade-off (slice 36): "newest not used here" can be a device
  another machine registered; the warning names the victim;
  `--no-auto-evict` / `--evict <id> --yes` give control back.
- Design limit: one TCP connection multiplexes every WireGuard datagram —
  TCP head-of-line blocking + meltdown under load are inherent (RUNBOOK
  §10b/§12a); LWO/QUIC/Shadowsocks are the Mullvad APP's obfuscation.
- The field profile on the Mac is still corrupt until the next
  relay/doctor --fix recovers it (slice 42 recovery; TEST_PLAN L.6).
- Process lesson (seventh cut-off): run 35 pushed the slice-51 code but
  died before the checks; run 36's audit found TWO real bugs that the
  offline tests alone could not catch — the TXT wire format had been
  "confirmed" through a transforming API (DoH JSON), and the BND peer
  substitution only misbehaves through the forwarder. Lesson: confirm
  wire formats ON THE WIRE, and review routing assumptions against the
  actual topology before the done commit. Git is the evidence; every
  slice step is pushed before the next one.

## Sources

HANDOFF/SOURCES.md: NodeMaven SDK + auth/UDP/sticky/filter docs,
tcp(7)/tcp_wmem, rustup, launchctl/launchd.plist, Mullvad postinstall +
issue #4215 + restrictive-locations + dns-leaks guides, Surge manuals
(DNS overview/dns-server/advanced/encrypted, udp/socks5/general policies,
Enhanced Mode, MITM), Surge kb FAQ, wireguard.com known-limitations,
tailscale#15526 (hotspot range), RFC 6052/6147 mechanism analysis, live
relay-list + DNS/DoH/Range measurements, the run-36 whoami WIRE-format
hexdump (three resolvers) + OpenDNS echo + UDP-vs-TCP egress observation,
macOS SYN-timeout article + canboat errno, reqwest#2947, dscacheutil(1),
dnsleaktest mechanism + WebRTC candidate semantics, ips.al/tls's own
mechanism text, FoxIO JA4T (primary), ip2geo passive-OS-fingerprinting,
field transcripts, run-19/23/25/26/32/36 audits, LAST_RUN design pastes,
`is_shared` E0658 on stable 1.101.0, the live hijack rehearsal.

## Everything still untested

HANDOFF/TEST_PLAN.md A–M: A setup-failure self-heal on real launchd, B
relay install/restart with a live API, C install/PATH on the Mac, D the
full suite on macOS (expect 377), E live chain smoke, F macOS DNS
diagnostics, G --dns-fallback live in Surge, H real GUI-vs-daemon + cache
fallback, I the deep probe on the user's network, J the live auto-evict
DELETE/POST sequence, K the run-24/25 fixes (PATH-shadow override,
reserved-answer verdict on the REAL resolver, empty-account registration,
live relay fetch + handshake), L the run-31/32 fixes (routed NodeMaven
check through real Surge + Mullvad, Auth-final, bootstrap/transport
labels, Surge-first routes, corrupt-profile recovery rehearsal), M the
run-33–36 fixes (leak-guard rendering + [Host] pin live, [4/4] refusal →
dashboard-toggle-ON sequence, DNS-leak/WebRTC UK expectations, opt-outs,
ips.al/tls §13d expectations). Real hostile-network filtering and
throughput are measurable only on the user's network.

## Deliverable

Per LAST_RUN.md: no binary — the user builds on macOS himself. `main`
builds clean (Linux-verified; macOS steps in TEST_PLAN C/D); the exact
pull/build/install/run commands with credential placeholders are in the
final chat reply.
