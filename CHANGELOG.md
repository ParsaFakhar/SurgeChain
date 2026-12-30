# Changelog — Rust port (`surgechain` 2.0.0) vs `legacy/surgechain.py` (1.0.0)

Every deliberate modification relative to the Python implementation.⁣⁣ Audit IDs
refer to `HANDOFF/AUDIT.md`.︌︌ Items are labelled **bugfix** (demonstrable defect
in the Python code),︌︌ **improvement** (no demonstrable bug),‬‬ or **semantic
change** (behaviour deliberately different,︋︋ per the task's requirements).‬‬

## Run 38 — macOS field fixes, Thunderbird, full `--proxy` input + HTTP mode (Multilogin), sticky rotate, fingerprint-library verdict (`2.3.0`)

Run 36/37 closed with PROJECT COMPLETE. The user's 2026-12-30 LAST_RUN
field transcripts reopened it with three demands (Thunderbird on the same
residential IP; a library to make the TCP handshake "perfect macOS"; accept
a full `host:port:user:pass` proxy with HTTP 8080 for Multilogin and a
sticky `rotate`) plus two macOS field bugs. → slices 54–61. Crate version
unchanged (`2.3.0`). Tests 377 → 393.

- **bugfix (slice 55a):** the macOS-only unit-test failure
  `install::tests::first_on_path_picks_the_earliest_executable_copy` —
  `first_on_path_in` canonicalizes its result (`/var/folders` →
  `/private/var/folders` on macOS) but the test compared the raw tempdir
  path. The test now compares canonical paths. Test-only; the production
  canonicalization is correct.
- **bugfix (slice 55b):** `verify` **[4/4]** failed on macOS with
  "Resource temporarily unavailable (os error 35)" (EAGAIN). `udp::check`
  dialed only the FIRST TCP-connectable candidate; a stale [Host] pin that
  completes the TCP handshake (kernel backlog/LB) but never answers the
  SOCKS5 greeting blackholed the probe (run 1 had one stale pin; run 2 had
  five and worked). Now EVERY pinned/resolved candidate is tried through the
  whole SOCKS5 exchange; a transport/timeout failure falls through to the
  next pin, definitive answers (Refused/Auth/Other) stop at once.
  WouldBlock/TimedOut map to an honest "the gateway accepted TCP but did not
  answer the SOCKS5 exchange in time (timeout)" detail; the socket is reset
  to blocking after `connect_timeout`; the Network hint names the stale pin.
  +2 tests (silent-TCP honest timeout; stale-first-pin fall-through).
- **bugfix (slice 55c):** the API/check fallback label said "bootstrap path:
  no usable Surge listener" even when Surge's listener ANSWERED but its
  tunnel route failed (the `devices` transcript printed both contradictory
  lines). `api_client`/`api_relays`/`nm_check_routed`/`udp_check_routed` now
  distinguish "Surge's listener answered but its tunnel route failed" from
  "no usable Surge listener".
- **improvement (slice 56):** Thunderbird rides the residential exit — the
  default PROCESS-NAME rules are now Chrome + Thunderbird
  (`/Applications/Thunderbird.app/`, `include-children`), both owned and
  re-rendered idempotently; `--process-rule` still replaces the default.
- **improvement (slice 57):** full `--proxy host:port:user:pass` input.
  `parse_proxy_string` + `parse_username_tokens` rebuild the Location +
  UsernameOptions from the username tokens (unknown token refused; no sid =
  rotating). A `Transport` enum (socks5/http, port 8080 = http, explicit
  `--proxy-transport` override) and the options template persist in state
  (serde defaults keep old files loading). `setup` uses the pasted proxy
  (explicit `--sid` wins); `rotate` keeps the template and swaps ONLY the sid
  (sticky norotate/zip/speed survive). The [3/4] credential check and the
  Surge [Proxy] line are transport-aware (http carries no udp-relay; the
  CONNECT forwarder is a transparent tunnel so the local probe speaks http
  or socks5h through it). +6 parser unit, +4 integration, +1 state test.
- **improvement (slice 58):** HTTP-mode UDP/WebRTC routing — a SOCKS5 UDP
  sibling `<policy>-UDP` on the gate's 1080 (same creds = same exit) plus
  `PROTOCOL,STUN,<policy>-UDP` BEFORE the process rules so WebRTC STUN rides
  the residential exit instead of the UDP-less http policy; [4/4] dials the
  SOCKS5 sibling port in HTTP mode (UDP ASSOCIATE is SOCKS5-only). SOCKS5
  mode unchanged. +2 surge tests.
- **research (slice 59):** demand-2 verdict — NO client-side library makes
  the TCP/JA4T handshake "perfect macOS" through a residential exit.
  uTLS/curl-impersonate/curl_cffi/tls-impersonate-proxy shape TLS (JA3/JA4)
  + HTTP/2, not the kernel SYN; the proxy terminates TCP so the site sees
  the exit peer's stack (FoxIO primary + scrapfly guide). Real levers are
  exit-side only (provider OS spoofing — NodeMaven has none; self-hosted
  macOS UK exit; a userspace TCP stack on the exit host). RUNBOOK §13e +
  7 SOURCES rows.
- **docs (slice 60):** "Mullvad didn't connect in Surge at all" diagnosis
  (tool side healthy; PROBABLE profile not reloaded/activated or an old
  device key; congested Oslo relay secondary). RUNBOOK §9 +2 rows +
  paragraph; TEST_PLAN header 393 + step N + run-38 unverified items.
- **docs (slice 61):** RUNBOOK §14 (full --proxy / HTTP mode / Thunderbird /
  sticky rotate), this CHANGELOG, FINAL.md rewrite, SOURCES audit row.
- Security note unchanged: the NodeMaven password is still in LAST_RUN and
  git history; rotation + history purge remain USER actions (the run-38
  "scrub" commit 04b94e1 was empty).

## Run 33–36 — leak guard (DNS + WebRTC through the UK exit), UDP-relay verify [4/4], TLS/TCP fingerprint research (`2.3.0`)

Run 32 closed with PROJECT COMPLETE (slice 47). The user's 2026-12-29
LAST_RUN notes reopened it with two demands: (1) DNS-leak and WebRTC-leak
sites must show the UK residential exit — NOT Norway, the real IP, USA, or
a different UK IP — WITHOUT disabling WebRTC or hardening the browser;
(2) ips.al/tls reports "linux/android" on the macOS device — can the
fingerprint be made macOS? → slices 49–53. Crate version unchanged
(`2.3.0`). Tests 341 → 377.

- **research (slice 49, run 33):** leak-path diagnosis, 12 SOURCES rows,
  every mechanism labelled confirmed/probable/unverified. Confirmed:
  `dns-server = 10.64.0.1` egresses at the MULLVAD relay (Norway) —
  dnsleaktest-style sites show the RESOLVER's egress; NodeMaven sticky
  substitution explains "a different UK IP"; NodeMaven residential UDP is
  OFF by default (dashboard toggle); Surge DoH goes DIRECT unless
  `encrypted-dns-follow-outbound-mode=true` and needs a [Host] pin when
  the proxy server is a domain. Probable: browser Secure DNS = the "USA"
  resolver; Enhanced-Mode-off / ipv6-vif-off = the real-IP paths.
- **improvement (slice 50, runs 34–35):** the leak-guard profile rendering
  (default ON, `--no-leak-guard` persisted opt-out in state AND config):
  [General] `udp-policy-not-supported-behaviour=REJECT`, `hijack-dns=*:53`,
  `encrypted-dns-server=https://8.8.8.8/dns-query` +
  `encrypted-dns-follow-outbound-mode=true`, `icmp-forwarding=false`,
  `ipv6-vif=auto`; [Rule] `PROTOCOL,DOH,<NodeMaven>` before FINAL; [Host]
  `gate.nodemaven.com` pin resolved at setup via trusted DoH (reserved
  answers rejected; persisted `host_ips`; rotate/relay keep it). WebRTC
  stays fully ON — the traffic is ROUTED through the residential exit,
  nothing is blocked or hardened. +13 tests (354).
- **improvement (slice 51, runs 35–36):** `verify` **[4/4] UDP-relay
  check** — `src/net/udp.rs`: SOCKS5 UDP ASSOCIATE (RFC1929 auth, rep-code
  mapping) + DNS whoami (TXT `whoami.ds.akahelp.net` @8.8.8.8, fallback A
  `myip.opendns.com` @208.67.222.222) reveals the UDP exit IP = the WebRTC
  srflx candidate. The TCP control rides the ConnectForwarder when Surge
  is up (bootstrap direct otherwise, pinned `host_ips` preferred); UDP-vs-
  TCP exit compare + ipinfo geo on mismatch (a non-UK UDP exit FAILS
  verify); dashboard-toggle guidance on refusal; `--no-udp-check`; labels
  renumbered /4. +19 tests in the run-35 wip (373).
- **bugfix (slice 51, run-36 audit):** two bugs in the run-35 wip code,
  found by review + live measurement before the done commit: (1) the TXT
  whoami parser missed the WIRE format — the pairs are SEPARATE
  character-strings ("ip" then "<addr>"); run-35's DoH-JSON check had seen
  the CONCATENATED form (Google's JSON merges strings), and the OpenDNS A
  fallback would have silently masked the miss in the field. Hexdump from
  8.8.8.8/1.1.1.1/208.67.222.222 confirmed the split; both forms now parse.
  (2) a 0.0.0.0 BND.ADDR ("same host as the TCP connection") through the
  ConnectForwarder was substituted with the forwarder's 127.0.0.1, not the
  gateway — datagrams would go nowhere and surface as a misleading
  NoAnswer. `check()` now re-pins the relay to the gateway's `host_ips`;
  no pin + loopback peer = an actionable Other naming the [Host] pin.
  +4 tests (377).
- **research (slice 52, run 36):** ips.al/tls's "linux/android" is the
  **JA4T TCP OS guess** (the residential exit peer's SYN fingerprint), NOT
  a TLS verdict — the site's own docs and FoxIO confirm a proxy's TCP
  fingerprint replaces the client's. The TLS ClientHello passes
  end-to-end unchanged (SOCKS5/WG/shim carry bytes; Chrome's hello is
  near-identical across OSes) → the "Chromium" guess is correct; keep MITM
  OFF (Surge re-originates TLS only for [MITM] hostnames). The RTT-gap
  check flags any multi-hop chain regardless of OS. No macOS-TCP lever
  exists with a residential SOCKS5 exit (NodeMaven has no OS targeting);
  UA spoofing refused per the task's no-hardening constraint. RUNBOOK §13
  + 4 SOURCES rows; no code change.
- **docs (slice 53, run 36):** RUNBOOK §12b rows refreshed for the leak
  guard + new §12d + verify labels /4; TEST_PLAN run-36 header + step M;
  this section; FINAL.md rewritten for runs 33–36.

Security note unchanged: credentials in PUBLIC history (35ca652) still
look real; rotation + history purge remain USER actions.

## Run 26–32 — relay/profile atomicity + recovery, saved-account API fallback, server rotation, NodeMaven only through Mullvad, Surge settings checklist (`2.3.0`)

Run 26 closed the run-20–25 round (slice 40 write-up, PROJECT COMPLETE).
The 2026-12-28T22:28 field transcript (524 lines, git 27d1849) reopened it
with five new demands → slices 42–46. Crate version unchanged (`2.3.0`).
Field confirmations from that transcript: slice 38 (PATH-shadow install)
and slice 39 (reserved-answer POISONED DNS verdict) both WORK live; setup
succeeded via the NodeMaven retry (device slots 4/5, UK/BT exit, relay
no-osl-wg-101, handshake 172 ms).

- **bugfix (slice 42, runs 27–28):** the "not connecting at all" relay
  failure, fixed at three layers. (a) ATOMICITY:
  `commands::commit_conf_then_state` rewrites the profile BEFORE saving
  state.json (relay AND rotate); a failed rewrite leaves state + profile +
  shim on the OLD relay instead of pointing state at a relay the profile
  never got. (b) RECOVERY: `write_profile` rebuilds from the newest
  balanced `.bak-*` backup when the live managed block is corrupt (the
  field's "unterminated surgechain managed block … refusing to rewrite"
  dead-end, also hit by `doctor --fix`); the corrupted file is still
  backed up first. (c) ROOT CAUSE: legacy takeover emitted NESTED managed
  opens (the Rule block landed INSIDE the WireGuard region because
  `next_header` counted the region's internal header as a user boundary);
  Surge re-saving such a file is the plausible source of the dropped
  marker. `next_header` now ignores headers inside managed regions;
  `strip_managed` refuses a nested open and requires strict open/close
  alternation (a stray close is corruption too — the old parser silently
  ATE user lines between blocks). 306 tests (+10).
- **bugfix (slice 43, runs 29–30):** `devices` prompted for the Mullvad
  account although setup had saved it, then died on a bare direct dial
  (Connection refused) with no fallback. `account_or_ask`: flag/env →
  state.json → config.json → prompt (LAST resort); `nm_proxy_from_dir`:
  state full username → config base login → None; `api_client` for
  devices/evict: explicit `--api-proxy` honored ALONE, else cheap
  `probe_api` per route, first 2xx wins, block page = next route;
  `locations` gained the relay-cache fallback. 318 tests (+12).
- **feature (slice 44, run 30):** Mullvad server rotation.
  `pick_relay_avoiding` in src/relay.rs: a bare `surgechain relay` lands
  on ANOTHER server in the SAME location (the user's "rotating on
  Norway/Oslo on another server"); an explicit hostname request wins over
  avoidance; a single-relay location widens to the same COUNTRY (loud
  warning); a single-relay country keeps the current server (rotation
  impossible, warned). Country/city change stays `--mullvad-location`.
  relay() also got the outer cache catch (a dead explicit `--api-proxy`
  no longer blocks rotation when the cache knows the relays). 330 tests
  (+12).
- **feature (slice 45, runs 31–32):** NodeMaven only through Mullvad (user
  demand: "we should never directly connect to nodemaven, only through
  Mullvad"). reqwest cannot chain proxies (seanmonstar/reqwest#2947, open)
  → `net::ConnectForwarder`: a local listener that sends
  `CONNECT host:port` through Surge's 6152 listener and pipes bytes on a
  2xx (non-2xx/dead upstream closes the client — reqwest sees a transport
  failure, never a fake tunnel; stop-on-drop).
  `commands::nm_check_routed[_with_target]`: Surge up → the socks5h check
  rides the forwarder (exits via Mullvad like the data plane); Ok/Auth
  answers are FINAL (a refused password is never retried directly);
  transport failure or no listener → the DIRECT dial, labeled "bootstrap
  path" (the first setup has no tunnel — the paradox's only solution).
  Wired into all four callers (setup preflight, verify [3/3] relabeled
  "through Mullvad when Surge is up", rotate post-check, config init).
  `trusted_doh_view`: Surge first, then NodeMaven, then direct.
  `api_client`/`api_relays` route order: direct → Surge (via Mullvad) →
  NodeMaven direct (labeled bootstrap); the cache-fallback registration
  client prefers Surge while the chain is up. `doctor --network` adds
  "Surge 6152 (via Mullvad)" + "NodeMaven via Mullvad" routes. RUNBOOK
  §10a/§10e/§10f/§11b. 341 tests (+11: 2 forwarder unit, 3 SOCKS5-over-
  CONNECT integration, 6 nm_route incl. 2 binary verify tests; all
  offline, serialized on the real 6152 port).
- **docs (slice 46, run 32):** the DNS-timeout / near-zero-throughput
  explanation + Surge app settings checklist. RUNBOOK §12a: the
  poor-network notification fires when a TCP handshake exceeds 2000 ms
  and the follow-up DNS probe (2000 ms budget) to `10.64.0.1` — which
  rides the single shim TCP connection — also stalls: TCP-over-TCP
  head-of-line blocking + double-retransmission meltdown under Chrome's
  parallel load (WireGuard officially refuses TCP mode; the shim is the
  price of UDP-blocked networks). Mitigations: keep `block-quic=adaptive`,
  rotate to a cleaner relay, reduce parallel load, opt-in `--dns-fallback`
  trade-off. §12b: app ON/OFF/values table (Enhanced Mode, Set as System
  Proxy, port 6152, DNS section incl. `encrypted-dns-follow-outbound-mode`
  default-DIRECT trap, `hijack-dns`, `allow-dns-svcb`, `vif-lockdown` beta,
  MITM off, skip-proxy semantics). §12c: 172.20.10.* = Apple hotspot
  (confirmed); the hijacked A+AAAA pair encodes one private IPv4 twice
  (probable DNS64-style translation); the chain is immune by design
  (socks5h + tunnel DNS + relay-by-IP). SOURCES: 8 rows from primary
  sources.
- **process (runs 29–32):** the cut-off pattern struck three more times.
  Run 29's slice-43 code was pushed but its done commit lost (run 30
  re-verified 318/0 and landed it). Run 30's slice-45 edits were chat-only
  and lost entirely (run 31 implemented from scratch). Run 31 pushed all
  slice-45 code + tests but died before the checks/done commit (run 32
  re-ran everything: 341/0, clippy/fmt clean — the LAST_RUN claim
  CONFIRMED — and landed the done commit). Lesson re-applied: git is the
  evidence, chat is not; every slice step is pushed before the next one.

## Run 24–25 — install defeats PATH shadowing, reserved-answer hijack verdict (`2.3.0`)

The 2026-12-28 field transcript ("still the same old issue") had two root
causes, both confirmed from git + code in the run-24/25 audits: plain
`surgechain` ran an OLDER copy earlier on PATH (so none of the run-20–23
fixes ever executed in doctor/setup/verify), and the system resolver
answered `api.mullvad.net` with **10.10.34.36** — an RFC1918 private address,
i.e. a hijacked answer, not an IP block. Crate version unchanged (`2.3.0`).

- **bugfix (slice 38, run 24):** `install::first_on_path[_in]` finds the
  FIRST executable `surgechain` on PATH — the copy the shell actually runs.
  When it shadows the chosen destination, its directory is writable (regular
  file, not a symlink) and no explicit `--dir` was given, `install`
  OVERWRITES that winning copy atomically and repoints the LaunchAgent →
  plain `surgechain` runs the new build with zero manual steps. Otherwise it
  warns loudly with the exact `rm` / PATH fix and prints the full destination
  path. `doctor inspect()` prints a shadow note at the TOP (fires even with
  no plist) naming the winning copy when it differs from both this binary
  and the agent's; `verify stale_warning()` names the PATH winner and, when
  the agent's copy is NEWER, advises `<agent> install` instead of a
  downgrading `doctor --fix`. RUNBOOK §11f.
- **feature (slice 39, run 25):** `net::health::is_reserved` — the ranges a
  PUBLIC API name can never legitimately resolve to (RFC1918, loopback,
  link-local, CGNAT 100.64/10, 0/8, broadcast, TEST-NET; v6 ULA, link-local,
  loopback, unspecified, 2001:db8::/32). `Resolved::summary` flags such an
  answer `!! RESERVED/PRIVATE — a hijacked answer, not the real host`;
  `verdict()` returns `PoisonedDns` for an ALL-reserved system answer with
  dead TCP **even without a trusted DoH view** (mixed reserved+public stays
  `IpBlocked`; `Works` still wins first). `deep_probe` prints the hijack
  explanation + next steps (`grep -i mullvad /etc/hosts`, router/ISP
  resolver; NodeMaven socks5h resolves remotely and bypasses the hijack)
  before any probe result, and the PoisonedDns wording covers the
  no-trusted-view case. RUNBOOK §10e. Sandbox-proven: hosts-poisoning to
  10.10.34.36 → flagged DNS line + POISONED DNS (trusted 45.83.223.193
  probed 206); honest answer → no flag, Works.
- **audit (runs 24–25):** LAST_RUN's "device-in-use check is faulty" claim
  is NOT reproducible in current code: the device list is a live API GET;
  with 0 of 5 slots registered setup creates directly (no reuse, no evict);
  `keep` (state.json) only protects against auto-evict and never assumes a
  device exists; `--reuse-device` is validated against the live list. The
  transcript behavior was the old PATH-shadowing binary's. TEST_PLAN K
  re-checks it live.
- **docs (slice 40, run 25):** RUNBOOK §10e reserved-answer paragraph +
  §11f PATH-shadow note; TEST_PLAN step K; SOURCES rows; FINAL.md rewritten
  for runs 24–25.
- Tests: 288 → 293 (38) → 296 (39). Run-25 checks on Linux (stable 1.101.0):
  release build OK, **296 passed / 0 failed**, clippy `-D warnings` clean,
  rustfmt clean. Toolchain note: `Ipv4Addr::is_shared` is still unstable
  (E0658) — the CGNAT range is checked manually.

## Run 20–23 — connect-timeout fixes, deep network probe, shim late-bind, device-slot auto-evict (`2.3.0`)

The 2026-12-26 field failure: direct `api.mullvad.net` died with
`client error (Connect): tcp connect error: Operation timed out (os error
60)` — a TCP CONNECT timeout, not the old body-read timeout — and the
NodeMaven retry died in the SEND phase, which nothing retried. Plus the
LAST_RUN demand: a full 5-device account must register the new device by
itself. Crate version unchanged (`2.3.0`); behavior/robustness fixes.

- **research (slice 31, SOURCES.md):** `api.mullvad.net` = ONE A record,
  TTL 60 s, NO AAAA (three views agree) → broken-IPv6 out for this host;
  the API honors `Range: bytes=0-0` → 206 + 1 byte (a cheap probe);
  macOS blackholes a SYN for ~75 s → os error 60; reqwest `is_timeout()`
  is TRUE for OS connect timeouts (the old retry arm skipped them);
  Mullvad official: restrictive countries block by IP-list + DPI, the API
  itself may be blocked. Which mechanism hits the user's Mac: UNVERIFIED
  until TEST_PLAN I runs there.
- **bugfix (slice 32):** `net::build` sets `connect_timeout(10 s)` — a
  blackholed IP fails fast and the next address is tried instead of a
  ~75 s stall; `send_text` retries a GET's SEND-phase timeout once (writes
  are still never retried on timeout); `Mullvad::probe_api` (Range
  bytes=0-0, no retry, non-2xx reported not errored) replaces the full
  relay-list GET in `doctor --network` routes — seconds, not 90 s.
- **feature (slice 33):** `doctor --network` deep probe
  (`src/net/health.rs`): trusted DoH view (NodeMaven first, then direct),
  system-vs-trusted answer comparison, per-candidate TCP probe (IPv4/IPv6
  labeled) + forced-IP HTTPS (`.resolve`, Range), phase classification
  (dns/connect/tls/headers/body), and a verdict: Works / PoisonedDns /
  IpBlocked / HttpBlocked(status) / Filtered(phase) / NoDns / Unknown.
  RUNBOOK §10e has the table. Sandbox-proven: honest → Works; hosts
  poisoning → PoisonedDns with the trusted IP probed OK.
- **bugfix (slice 34):** `report_shim` slept a fixed 700 ms and checked the
  shim port ONCE — a slow bind read as "did not stay up" (the transcript's
  double restart). Now `poll_until` polls up to 5 s in 100 ms steps; the ok
  line says "took N.N s to bind" when it waited ≥1 s; the failure line says
  "NOT listening after 5 s".
- **semantic change (slice 36, LAST_RUN demand 2026-12-26):** on a full
  5-device account `setup` now frees a slot AUTOMATICALLY — it deletes the
  NEWEST device that is NOT the one state.json points at (`keep`, matched
  by id or name; dated before undated, id tie-break), with a loud warning,
  then creates the new device. This reverses audit A7/A8's "eviction is
  NEVER automatic" FOR SETUP ONLY, per the user's explicit demand (the
  user pasted the intended design into LAST_RUN.md). Guardrails:
  `--no-auto-evict` restores the refuse; explicit `--evict <id> --yes`
  still wins; `RegisterOptions::default()` stays safe (no auto-evict);
  create 400/409/429 never triggers a second eviction round. RUNBOOK §11h.
- **docs (slice 35):** RUNBOOK §10e/§11h, TEST_PLAN steps I/J, SOURCES
  rows, FINAL.md rewritten for runs 20–23.
- Tests: suite 247 → 255 (slice 32 +8) → 274 (slice 33 +19) → 278 (slice
  34 +4) → 288 (slice 36 +10). Run-23 checks on Linux (stable 1.101.0):
  release build OK, 288 passed / 0 failed, clippy `-D warnings` clean,
  rustfmt clean. No binary deliverable — the user builds on macOS
  (commands in the final chat reply; TEST_PLAN C/D).

## Run 16–18 — hostile-network API robustness, honest GUI detection, opt-in DNS fallback (`2.3.0`)

Three field problems from the 2026-12-25 transcript (HANDOFF/LAST_RUN.md):
the relay-list download timed out through NodeMaven, the "the Mullvad app is
running" hint appeared with the GUI quit, and `am.i.mullvad.net` would not
answer (suspected macOS DNS). Crate version unchanged (`2.3.0`); these are
behavior/robustness fixes, not a release bump.

- **bugfix (slice 26):** the relay list is 753 KB / 563 relays (measured,
  SOURCES.md); over a residential SOCKS proxy it can exceed reqwest's 30 s
  TOTAL timeout → the field "error decoding response body: operation timed
  out". `mullvad::send_text` now gives the relay-list GET a 90 s timeout and
  retries a GET once on a body-read timeout (writes/POSTs are never retried).
  Every successful fetch is cached verbatim at `<state-dir>/relays.json`
  (atomic, 0644 inside the 0700 dir); when every API route fails, `setup` AND
  `relay` fall back to the cache (warn + age). `--relay-cache` now works
  outside `--dry-run` too. `load_cache` rejects a relay-less cache.
- **bugfix (slice 27):** `pgrep -f "Mullvad VPN.app"` matched the root
  `mullvad-daemon`, whose argv contains that path and which survives quitting
  the GUI (Mullvad postinstall + issue #4215, SOURCES.md) → the wrong "app is
  running" hint. Now `pgrep -x "Mullvad VPN"` (the installer's own
  discriminator) detects the GUI; the daemon is detected separately
  (`pgrep -x mullvad-daemon`); `api_path_hint` and `doctor --network` are
  honest when only the daemon runs. Linux regression test: a fake daemon in a
  "Mullvad VPN.app" path is NOT the app; a fake GUI is.
- **feature (slice 28):** opt-in `setup --dns-fallback` appends `, system` to
  `[General] dns-server` (`10.64.0.1, system`). Surge queries ALL servers
  concurrently and the first valid answer wins (SOURCES.md), so this leaks
  queries to the ISP and a poisoned NXDOMAIN could win — hence opt-in, for
  networks where tunnel DNS alone cannot bootstrap. The `[WireGuard mullvad]`
  section stays tunnel-only. Persisted in `state.json` (serde default false)
  so `rotate`/`relay` keep it, AND in the saved config (`config init
  --dns-fallback` / `--no-dns-fallback`, `apply_config` OR-merge) so a bare
  `setup` keeps it too. Default off everywhere.
- **tests:** suite 235 → 247 (slice 26 +7, slice 27 +1, slice 28 +4: surge
  render/merge, state round-trip, config round-trip, bare-setup integration).
  clippy `-D warnings` and rustfmt clean; release build OK on Linux 1.101.0.
- **docs:** RUNBOOK (DNS bootstrap order, hostile-network playbook,
  LWO/Shadowsocks note, `install` not `cp`, macOS resolver note, when to use
  `--dns-fallback`); HANDOFF/TEST_PLAN.md macOS steps F–H (incl. DNS
  diagnostics `scutil --dns`, `dscacheutil`); SOURCES.md rows.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the exact
  pull/build/install/run commands are in the chat reply.

## Run 15 — a failed `setup` and `relay` heal the service too (`2.3.0`)

The field transcript (2026-12-24) showed the user running `service install` by
hand after `setup` aborted on a filtered `api.mullvad.net`. Run 13 wired
`ensure` into `verify` and the `setup --install-service` success path; two
paths were still silent:

- **bugfix:** the `setup` FAILURE path now calls `service::ensure` before
  printing the network hint. With a previous `state.json` the shim is
  installed/bootstrapped/restarted even when the API is unreachable — the exact
  manual `service install` from the transcript. A failure of `ensure` itself is
  a warning, never a replacement for the original error. No-op without
  `state.json` (a first-run failure installs nothing) and off macOS.
- **bugfix:** `relay` used `restart_if_installed`, a silent no-op when the
  agent was never installed. Now: restart when the plist exists (the running
  shim must reconnect to the NEW relay — `ensure` alone would report a healthy
  old-relay shim OK), `ensure` when it is missing (install + bootstrap).
- **tests:** `tests/setup_failure.rs` (2): a first-run failure keeps its
  original error and installs no agent; a failure with an existing state keeps
  the original error and the state bytes even when the self-heal cannot run
  (HOME removed → `ensure` fails softly; on macOS the test asserts the warning
  appears). macOS-safe by design: `cargo test` never bootstraps a real
  LaunchAgent. The macOS self-heal itself is `HANDOFF/TEST_PLAN.md`.
- **verified:** run 14's environment-sensitive shim overflow test fix (24 MB
  flood) passes on a kernel with `tcp_wmem` max 4 MB; full suite 235 tests,
  clippy `-D warnings`, rustfmt clean.

## Run 13 — one command to install, and commands that heal (`2.3.0`)

Field run 12 (2026-12-24 11:25) proved the new check on the machine, and found
three remaining paper cuts:

* `~/bin/surgechain doctor --fix --from …` → `error: unexpected argument
  '--from'`. The binary in `~/bin` was still 2.1.4; **the stale binary is
  exactly the one that cannot know the new flags**. The fix is to run the new
  build (`./target/release/surgechain …`) when deploying, and to make plain
  `surgechain` work so the question does not come up again.
* `zsh: command not found: surgechain` for every command: `~/bin` is not on
  `PATH`. `~`-paths worked, bare names did not.
* `setup` aborted on an unreachable `api.mullvad.net` *before* reaching its
  service step, and the shim was left `not loaded`; the user started it by
  hand. `verify` would have failed on a dead shim for the same reason.

- **feature:** `surgechain install [--dir DIR] [--no-path] [--no-service]
  [--dry-run]`. Copies itself to the directory the LaunchAgent already uses
  (no churn), else a writable directory already on `PATH`
  (`/usr/local/bin`, `~/.local/bin`), else `~/bin`; appends a marked
  `# >>> surgechain >>>` block to `~/.zshrc` (or `~/.bash_profile`) with a
  timestamped backup when the directory is not on `PATH`; repoints the agent at
  the copy and makes sure the shim is serving. Idempotent: a second run writes
  nothing. `--dry-run` prints the plan.
- **feature:** `service::ensure()` - install if missing, bootstrap if booted
  out, restart if the bridge inside the job is dead, stop a stale shim that
  holds udp/51820 (after `ps` confirms it), then confirm the socket is bound.
  Now called by `verify` (before the probe) and by `setup` (after the profile),
  so "the shim is not running" no longer needs a second command from the user.
- **feature:** `setup --install-service` points the agent at the binary that is
  running *and* ensures it is serving, instead of stopping at "LaunchAgent
  installed".
- **improvement:** a `setup` that fails on the network now says what
  `state.json` already holds ("device '…' (10.x.x.x) on relay …; you do not
  need setup again"), because re-running setup registers a **new** device and
  the API is only needed for that, `relay`, `devices`/`evict`. The
  `api_path_hint` says the same.
- **improvement:** `doctor` notes when the agent's directory is not on `PATH`
  ("plain `surgechain` will not be found - run `surgechain install`").
- **docs:** RUNBOOK now starts at `./target/release/surgechain install`, phases
  1-5 use plain `surgechain`, and §11e/§11f cover the stale-binary flag trap and
  "command not found".
- **tests:** 3 in `tests/install.rs` (copy + 0755 + one PATH block + idempotent;
  plist directory reused with `--no-path`; `--dry-run` writes nothing) and 3
  unit tests for the rc edit (`PathEdit`, canonical membership, `$HOME/bin`
  already-present).

## Run 12 — the deployment is checked, not assumed (`2.2.0`)

Field run 11 ended with a working chain but three near-misses that each burned a
session: a plist from the Python era, a plist pointing at a path that moved,
and — the expensive one — `~/bin/surgechain` from the *previous* run still
being what launchd executed after `cargo build` produced a new binary. launchd
keeps such a job healthy-looking; every symptom (a refused `[1/3]`, a dead
handshake in Surge, a `service status` that says "running") points at the
network instead of at the stale file.

- **feature (new module `deploy`):** `doctor` now inspects the *deployment*
  against the binary you are running: the plist's `ProgramArguments`,
  `--state-dir` and `KeepAlive`; whether the program path exists, is a symlink,
  or holds a different build (BLAKE2s of both files, no execution of the target);
  whether the job is loaded, its `state`/`pid`/`last exit code`/`runs`; and
  whether the pid that `lsof` says holds udp/51820 is the pid launchd owns.
- **feature:** `doctor --fix` repairs each of those: atomically replaces the
  stale installed binary with this one (0755, refuses any path not named
  `surgechain`, so a tampered plist cannot redirect it), rewrites the plist
  (repointing Python-era / moved / `target/` / symlinked paths), bootstraps or
  restarts the job, and `SIGTERM`s an orphan shim only after `ps` confirms the
  pid is a `surgechain` process. It then **re-inspects** and prints the last
  lines of `bridge.log` if anything survived, so the repair is verified.
- **feature:** `doctor --fix --from PATH` deploys a build other than the running
  binary — `cargo build --release && ~/bin/surgechain doctor --fix --from
  target/release/surgechain` is the whole rebuild-and-redeploy step.
- **safety:** repairs never downgrade. If the installed binary is *newer* than
  the one asking, `doctor` says so (`the agent runs a newer build than this
  binary`) and `--fix` leaves it alone; the same guard is in the `service
  start|restart` sync, so running an old `~/bin` copy cannot overwrite a fresh
  `target/release` build. After a replacement the job is restarted, because
  launchd has already mapped the old image.
- **feature:** `service start|restart` call the same sync first. A stale
  installed copy is refreshed and a repointed/re-rendered plist is re-bootstrapped
  instead of kickstarted, so the plain restart cannot run yesterday's code.
- **feature:** `verify` prints one warning up front when the agent clearly runs
  another build; `bridge` explains `Address already in use` by naming the pid
  that holds the port.
- **bugfix (found while testing the above):** the old `doctor` *deleted* a
  Python-era or moved-binary plist (`Fix::Unlink`) and only re-installed the
  agent when a state dir existed — on a fresh checkout it left no agent at all
  and the next run said "no plist", which reads like a clean install. The plist
  is now rewritten, never deleted, and a root-owned plist is rewritten as you
  (which also drops the ownership that made launchd ignore it).
- **feature:** the Surge profile is compared with `state.json` too (private key,
  device `self-ip`, relay public key, shim endpoint). A profile written for a
  previous device or relay cannot handshake, and used to look like a blocked
  port; `--fix` regenerates the managed sections through the same merge+backup
  path as `relay`/`rotate`, keeping your own rules and writing a `.bak`.
- **feature:** the saved config (`config.json`, holds the proxy password) became
  a fixable finding: `doctor --fix` chmods it to 0600.
- **tests:** 12 unit tests in `deploy` (plist parsing/escaping, Python, missing
  target, byte-different build, newer-installed build, identical build,
  `--state-dir` drift, plist round-trip, the `surgechain`-name guard, profile
  drift x3) and 4 in `tests/doctor.rs` (real binary: stale copy replaced
  byte-for-byte + 0755, Python plist repointed, `target/` ghost repointed,
  clean tree quiet).

## Run 11 — the shim never served (`2.1.4`)

First field run with a written profile (2026-12-24 10:10): 2.︄1.︄3's new line
printed `shim: udp/51820 NOT listening`,︂ `verify [1/3]` died with `reading from
the shim: Connection refused`,︍ and launchd showed `last exit code = 0` with
`job state = exited` every 10 s.‬

- **bugfix (root cause, present since the Rust port):** `bridge` called
  `Handle::wait()`,︎ and `wait()` *stops* the shim and joins its threads.⁫ The
  daemon therefore bound udp/51820, printed "listening on udp://…", and exited
  0 one instruction later.⁣ launchd's KeepAlive respawned it every 10 s,‭
  nothing was ever bound,⁣ and every WireGuard handshake through the shim was
  refused - so `verify` and Surge could never have worked with the Rust binary.⁫
  New `Handle::serve()` blocks while the shim serves,︆ returns only after
  `stop()`/SIGTERM, and errors if a worker thread dies;︆ `Handle::stopper()`
  lets another thread stop it.︃ `bridge` now calls `serve()`.︂
- **test:** `tests/shim.rs` -
  `serve_serves_until_stopped_instead_of_returning_at_once` (a serving shim is
  still alive 400 ms in,‬ and returns only after `stop()`);﻿ it fails against the
  old behaviour.

## Run 10 — a loaded job is not a running shim (`2.1.3`)

Field run 2026-12-24 09:58: `setup` saw `direct ok` (the app's tunnel was still
connected), registered `better diver → 10.156.23.20`,⁤ and wrote the profile.⁠
The remaining unknown is the shim: an earlier `service status` on this machine
already showed `last exit code = 0` and `job state = exited` - a job launchd
keeps respawning every 10 s whilst nothing is bound to UDP 51820,⁠ after which
Surge reports a dead handshake with no explanation.︌

- **feature:** `service install|start|restart|status` now ask `lsof -nP
  -iUDP:<port>` whether the process is really bound and print
  `shim: udp/51820 listening (<name> pid N)`, or a warning naming
  `bridge.log`. `launchctl print` describes the *job*; this describes the
  *process the job is supposed to keep alive*.

## Run 9 — DNS is a layer of its own (`2.1.2`)

Field run 2026-12-24 09:12, with the Mullvad app switched on but not yet
connected: `curl` could not resolve `am.i.mullvad.net`, `doctor --network`
printed `dns error: failed to lookup address information: nodename nor
servname provided` for the direct route and `SOCKS error: failed to create
underlying connection` for both NodeMaven routes, and `setup` still walked on
until it failed four steps later. Every one of those messages was true, and
none of them said **this Mac has no DNS**.

- **feature (`net::health`):** resolution and connectivity are now separate,
  testable queries - `resolve()` (system resolver), `tcp_ok()` (literal IP, so
  it works when DNS does not), and `resolvers()` (`scutil --dns` on macOS,
  `/etc/resolv.conf` elsewhere), with parsers unit-tested.
- **`doctor --network`** now starts with that block:
  `resolvers: 10.64.0.1` / `DNS api.mullvad.net` / `DNS gate.nodemaven.com` /
  `TCP 1.1.1.1:443` / `TCP 9.9.9.9:443`. A resolver of 10.64.0.1 that answers
  nothing is the Mullvad app's kill switch, not a blocked API - the verdict
  line now says so instead of blaming the API.
- **`setup`** refuses to start on a machine that resolves *neither* name, and
  names the state: the app has not finished connecting, wait for `Connected`.
  When only `api.mullvad.net` fails to resolve it warns and carries on (the
  NodeMaven route may still work).

## Run 8 — hostile-network diagnostics (`2.1.1`)

Field run, 2026-12-24: the NodeMaven pair was accepted (`auth ok, exit
95.144.32.4 - GB … AS2856 British Telecommunications`) and the wall moved to
`api.mullvad.net`, which answered on *neither* route. The error printed was
`error sending request for url (…︄)` — reqwest's outermost sentence, the one
that says nothing.

- **bugfix (diagnosis):** `Error`'s Display now walks the whole `source()`
  chain, so a network failure reads `…‎: client error (Connect): error
  connecting to socks proxy: SOCKS error: credentials not accepted`. Without
  this, "the API is unreachable" could not be told apart from "the proxy
  refused that hop".
- **feature (`doctor --network`):** tries every route (direct, NodeMaven base
  login, NodeMaven targeted login, `--api-proxy`), prints the full error and
  the elapsed time of each, and a verdict. Writes nothing.
- **bugfix:** the automatic API retry through NodeMaven used the *bare* base
  login; it now uses the full targeted username that the preflight just
  authenticated with.
- **feature:** a third automatic route — Surge's HTTP listener
  (`127.0.0.1:6152`) when it is up. That is the only one that works while the
  chain already runs, since it exits through Mullvad.
- **wording:** the Mullvad-app hint now distinguishes *running* from
  *connected*, and names the gate (`curl https://am.i.mullvad.net/json`).
- **docs:** RUNBOOK §11b — the order that works on a filtering network,︅ and
  why an active Surge profile plus the shim LaunchAgent is what stops the
  Mullvad app from connecting.︂

## Run 7 — the 0x01 was misread,‭ and the flags are typed once (`2.1.0`)

Field transcript, 2026-12-23 21:55: `setup` reported
`SOCKS error: credentials not accepted … (Network) - continuing` and only died
1 step later on `api.mullvad.net`.︇ Both symptoms had one cause.⁫

- **bugfix (why the auth failure looked like a network failure):**
  reqwest/hyper-util render SOCKS5 reply `0x01` as *"credentials not accepted"* -
  a string containing neither "auth" nor "407". `nodemaven::classify` tested
  `contains("auth")` first and `contains("connect")` last, so the message fell
  through to the network arm.︅ `CheckKind::Auth` (which aborts before a device
  slot is spent) was therefore never reached,︌ and setup carried on with a
  password the gateway had just refused.⁠ The wording is now split into
  `bent()`/`classify_msg()` with the auth markers ("credential", "not
  accepted", "user/pass", "0x01") tested **before** the generic network
  markers, and a unit test pins the exact field string.︃
- **improvement (the escape hatch for a filtered API):** when both the direct
  and the NodeMaven path to `api.mullvad.net` fail, `setup` now prints the only
  route such a network has left - start the Mullvad app,⁠ let its tunnel reach
  the API, rerun with `--no-wg-check`,﻿ quit the app before activating the
  profile - and says whether it found the app already running
  (`pgrep -f "Mullvad VPN.app"`).‬
- **feature (`surgechain config`):** the seven `setup` flags, saved once at
  `~/.surgechain/config.json` (0600, inside the 0700 state dir) and used as
  defaults by `setup`.​ `config init` asks for every value,⁮ folds/validates the
  NodeMaven login, tests the pair with one SOCKS5 request and stores the
  result; `config show` masks the password (and honours `--secrets` only on a
  terminal), `config path`,‍ `config clear`.‍ Precedence: flag/environment, then
  the file, then the prompt.⁠ `doctor` warns when the file is readable by
  others. **The password never appears in a `--dry-run` sample**, even when
  the file knows it - that sample is what gets pasted into reports.⁬
- **note:** the run-1 claim that `setup` "still prompts" for credentials is
  unchanged; what's new is that answering once is enough.⁬

## Run 6 — field-debug fixes (`2.0.1`)

Driven by a live macOS session: the chain failed with NodeMaven SOCKS5 `0x01`,︄
a ~0.⁤5 Mbit/s tunnel with a 0-byte upload,﻿ and a `sudo` run that left
root-owned files behind.︊

- **bugfix (root cause of the `0x01`):** the NodeMaven login was sent verbatim.︃
  A pasted account e-mail (`parsafakhar@2gmailcom`) reached the gateway with an
  `@` in it and was refused.‪ `nodemaven::normalize_login` now folds an address
  to the dashboard's `name_domain_com` form (`@`/`.` → `_`) and
  `validate_login` refuses empty/`-`/whitespace/`@`/over-200-byte logins before
  a socket exists.︌ A value without `@` is never rewritten,︃ so a correct
  dashboard username is untouched.⁪ **Deliberate divergence from the Python
  builder**, whose known-answer tests are updated accordingly.⁣
- **improvement:** `setup` now verifies the NodeMaven credentials *before*
  registering a Mullvad device.⁡ `nodemaven::CheckKind` separates `Auth`
  (abort: nothing registered, no profile written) from `Network` (warn and
  continue, since no answer isn't proof of bad credentials).⁣ `--no-proxy-check`
  skips it. Previously the `0x01` surfaced only after the profile had been
  written, which reads as "the tunnel is broken".
- **bugfix:** `--dry-run` was not dry — it saved state,︅ installed the
  LaunchAgent, probed the shim and wrote the real profile with placeholder keys.‭
  It now renders to stdout and returns before any of that;⁠ the sample carries an
  all-zero placeholding key and placeholder credentials,⁠ and needs neither
  credentials nor network.⁬ Pinned by `tests/setup_dry_run.rs`.‎
- **improvement:** uid-0 guard. `doctor::refuse_root` in `main` refuses to run as
  root with the repair instructions inline (`SURGECHAIN_ALLOW_ROOT=1` for
  containers/CI), and `service::ctl` refuses uid 0 on macOS,⁮ where a root-owned
  plist is invisible to the user's launchd.︂
- **new command `doctor [--fix] [--purge-state]`:** reports root-owned
  state dir / state.json / plist / `bridge.log` / Surge profile, a stale plist
  whose `ProgramArguments` no longer exists (e.g. still `surgechain.py`),​ and a
  state.⁫json whose mode is wider than 0600.︎ `--fix` removes what its owner may
  remove (a root-owned *file* in a user-writable directory can be unlinked),⁯
  re-installs the agent when it removed the plist,︅ and prints the exact `sudo`
  command for a root-owned directory,⁡ which cannot be repaired without root.︍
- **bugfix:** `tests/surge.rs` couldn't compile on a fresh clone (`0ddd2b6`
  deleted `legacy/Test.conf` but kept the `include_str!`);︅ the fixture is
  restored from `b11309c` (still redacted: `test-password`,︋ placeholder key).
- **improvement:** `verify` numbers its three checks,︉ prints
  `CheckResult::hint()` on failure, names the user name that was sent on an auth
  failure, and points at the Mullvad app when the handshake fails.︃
- **bugfix:** a dry run still **prompted** for the NodeMaven username and
  password, and still termed `api.mullvad.net` for the relay list - so on a
  network that filters Mullvad,︅ `setup --dry-run` failed outright (field report,
  second session). It now asks for nothing and renders a placeholder relay
  (`192.0.2.10`,⁮ TEST-NET-1) when `--relay-cache` is absent. Pinned by
  `dry_run_is_offline_without_a_relay_cache`.⁣
- **improvement:** the relay list is fetched *before* a device is registered.‭
  On a filtered network the run now fails without spending one of the five
  device slots.
- **improvement:** if `api.mullvad.net` is unreachable directly and no
  `--api-proxy` was given, `setup` retries the API **through NodeMaven**
  (`socks5h://`,︉ credentials percent-encoded via `Url`) and says so.‭ A wrong
  NodeMaven password is called out as such,⁯ because it looks identical from the
  API side. `SURGECHAIN_API_PROXY` covers the other commands.﻿
- **improvement:** the Mullvad client retries one fast transport failure
  (connect/DNS/reset) after 400 ms;⁬ a timeout isn't retried.︎ The network hint
  printed by `main` now lists the NodeMaven form,⁬ Surge's HTTP proxy and the
  `SURGECHAIN_API_PROXY` export.
- **docs:** `RUNBOOK.md` (preconditions, order of operations,⁤ what Surge's
  configuration test is allowed to show as ❌,‪ `sudo` repair, triage table) and
  a new §10 on hostile networks: API filtering, port/relay rotation when 443 is
  throttled, and what can't be fixed from here.⁤
- **known limitation (new):** the official NodeMaven SDK lists
  `city, country, filter, ipv4, isp, region, sid, speed, ttl, type` as the
  accepted parameter names — `zip` and `norotate`,⁮ which this builder emits,︇ are
  **not** in that list,‍ and an unknown name is answered `200` and dropped. Treat
  `--zip`/`--norotate` as unverified.

## Security / credentials

- **bugfix A18 (partial):** credentials redacted from the 7 legacy sample/test
  files that contained them (usage example, README, state.json, Test.conf,
  test_config.py, test_proxy.py, test_cli.py). Substitutions are consistent and
  the legacy suites still pass.︊︊ **Git history still contains the originals —
  the user must rotate the NodeMaven password and re-register the Mullvad
  device.** Redaction is not un-leaking.⁭⁭
- **improvement:** X25519 static secrets live in `x25519-dalek` types zeroed on
  drop (`zeroize`);⁯⁯ the Python script kept key bytes in ordinary `bytes`.‍‍
- **improvement:** `Mullvad` has a hand-written `Debug` that redacts the account
  number and cached bearer token;︍︍ NodeMaven error text is scrubbed of the
  password (`scrub`);︄︄ HTTP errors carry the response body only,‬‬ never request
  bodies/headers.
- **improvement:** SOCKS5/HTTP proxy credentials go through `basic_auth`,︂︂ never
  into a URL that could surface in error text.⁡⁡

## WireGuard (`src/wg`,⁯⁯ `src/crypto`)

- The Python cryptographic implementation was audited and found **correct**
  (RFC 7748 / RFC 8439 KATs,⁣⁣ Noise IKpsk2 transcript,⁭⁭ TAI64N, message sizes).
  It's replaced by maintained crates (`x25519-dalek`,︉︉ `chacha20poly1305`,︉︉
  `blake2`) pinned against the same KATs and a full handshake reference vector
  regenerated from the Python code with deterministic TAI64N/keys.
- **improvement:** HMAC-BLAKE2s is hand-written (the `hmac` crate cannot drive
  `Blake2s256` — lazy buffer kind) and pinned by 4 CPython-generated KATs.⁮⁮
  16-byte keyed BLAKE2s uses `Blake2sMac<U16>` (not a truncated 32-byte hash).‎‎
- **improvement:** transport receive now has a 2048-bit sliding replay window
  and a strict `receiver == own sender index` check, on both initiator and
  responder. The Python receiver had **no replay protection at all** (it
  decrypted any counter).︍︍ Send counters error at `u64::MAX` instead of risking
  nonce reuse. Sender index 0 is accepted (legal per the WireGuard spec).︆︆
- **bugfix A14:** the verify probe understands type-3 cookie replies and can
  retry with a valid mac2;⁮⁮ Python ignored them and reported "no handshake
  response" precisely when the relay was under load.‌‌
- **improvement D11:** added a non-destructive TCP-only probe mode;︋︋ the
  disruptive handshake probe remains the default (it reuses Surge's static key
  and forces a re-handshake — documented, unchanged semantics).
- **improvement:** X25519 DH rejects the all-zero shared secret (low-order
  peer key, RFC 7748 §6.1) explicitly.

## UDP-over-TCP shim (`src/tun`)

- Framing preserved exactly: u16 big-endian length prefix;⁠⁠ session-index
  routing and 64/32 insertion-order peer eviction match Python.⁡⁡
- **improvement:** bounded channel with `try_send` — datagrams are dropped and
  counted under backpressure in place of growing memory;​​ atomic stats
  (fixes the unsynchronised counters,︅︅ D8).
- **improvement:** dedicated writer thread with a socket write timeout;︅︅ a
  partial frame tears the connection down in place of desynchronising the
  stream. Reader per connection with read timeout + generation guard.︌︌
- **improvement:** reconnection runs in a supervisor off the packet path,︌︌ with
  endpoint port rotation (443/80/5001) and 0.⁤2→5 s backoff;︃︃ idle close is lazy
  (redial on next packet).︇︇
- **semantic change:** zero-length frames are rejected and counted
  (`bad_frames`) but keep the connection;︃︃ Python forwarded them.︆︆
- **improvement D7:** TCP keepalive idle set to 60 s via `socket2`;⁠⁠ Python
  enabled `SO_KEEPALIVE` but left the OS default idle (≈2 h on macOS).︅︅
- Known limitation kept (D12): one TCP connection still carries all datagrams;︃︃
  head-of-line blocking is inherent to UDP-over-TCP and is documented,​​ not
  "fixed". Relay dial remains IPv4-only (D14), as in Python.︃︃

## NodeMaven (`src/nodemaven`)

- **bugfix A9:** the base-username strip regex now removes **all 12** documented
  parameter markers (Python missed `-ttl-`,‭‭ `-ipv4-`,‭‭ `-speed-`,‭‭ `-norotate-`,‭‭
  producing duplicated/conflicting parameters when pasting dashboard strings).‍‍
- **semantic change:** input validation added where Python had none — SID must
  be 13 chars,︄︄ country must resolve to ISO-2,⁤⁤ base user name must be non-empty.‪‪
- **bugfix A3 (class):** the hand-written SOCKS5/HTTP client (which discarded
  pipelined bytes after the CONNECT reply) is replaced by reqwest's maintained
  implementation.
- **improvement:** SOCKS5 uses `socks5h` — the hostname is resolved by the
  proxy (matches Python's ATYP=domain) so no local DNS leak is introduced.‬‬
- Username grammar, ordering, TTL rendering (`500` → `8m20s`) and the country
  table (205 entries, generated from the Python dict) are preserved verbatim.‪‪

## Mullvad API (`src/mullvad`,⁤⁤ `src/net`)

- **bugfix A15:** `me()` propagates HTTP/auth errors. Python returned `{}` on
  any HTTPError, hiding revoked accounts and basing eviction decisions on a
  wrong slot count.⁭⁭ The limit falls back to 5 only when the *field* is absent.︍︍
- **semantic change A7/A8:** device eviction is **never automatic**.⁬⁬ Python
  defaulted `--yes` to true and deleted the *newest* device without asking.⁤⁤
  Now: a full account produces an actionable error listing all devices;︍︍
  deletion requires an explicit target (`--evict <id-or-name>`) **and** explicit
  confirmation (`--yes`);‪‪ `--reuse-device <name>` rotates a key without
  consuming a slot.︌︌ No "newest"/"oldest" heuristic exists.
- **bugfix A16:** a 400/409/429 on create propagates with guidance;︋︋ Python
  responded by evicting one more device ("whatever it is") and retrying,
  potentially destroying a device and still failing.‪‪ Nothing is deleted
  behind the user's back,⁢⁢ and the fresh keypair is never silently discarded
  after a deletion.⁯⁯
- **bugfix A13:** library code returns `Result`;⁮⁮ `die()`/`SystemExit` no longer
  escapes from API/relay/state functions. Only `main` maps errors to exit codes.⁪⁪
- **improvement A12:** reqwest parses status lines;⁯⁯ every non-2xx response is a
  typed `Error::Http { status, url, body }` (body truncated to 400 chars like
  Python). Redirects are not followed (Python didn't follow them either).‌‌
- **semantic change:** account numbers are whitespace-stripped (as Python) and
  must then be all digits;︋︋ public keys must be base64 of 32 bytes;‎‎ device ids
  are percent-encoded into URL path segments (Python interpolated raw).︍︍
- Endpoints, request bodies (`hijack_dns: false`),︍︍ token caching and the
  `Authorization: Bearer` flow are unchanged (endpoints live-verified
  2026-12-18, HANDOFF/SOURCES.md).
- **improvement:** shared reqwest client factory (`src/net`): rustls TLS,
  30 s default timeout,︂︂ `surgechain/{VERSION}` User-Agent, connection pooling
  instead of `Connection: close`.⁠⁠ Scheme-less `--api-proxy` still defaults to
  `http://` with Python's default ports (8080 HTTP / 1080 SOCKS); `socks5` is
  upgraded to `socks5h` (remote DNS, as Python's ATYP=domain).‎‎
- **semantic change (minor):** the NodeMaven check now also sends the
  `surgechain/{VERSION}` User-Agent (Python sent it only on `http_json`).​​

## Relay selection (`src/relay`)

- Python semantics preserved exactly: active relays only;﻿﻿ hostname match
  (case-insensitive) first; then code regex `[a-z]{2}-[a-z]{2,4}` exact, then
  country-prefix; `Country[/Region[/City]]` resolved city-first via the
  NodeMaven helpers; same-country/city fallback warns;⁪⁪ an empty match pool
  falls back to all active relays;︃︃ weights are `max(1, weight or 100)`.︂︂
- **improvement:** `pick_relay` returns `Result` (Python `die()`d inside
  selection) and takes an injected RNG,⁪⁪ making the weighted draw deterministic
  in tests (15 unit tests incl.︍︍ a 4000-draw weight-bias check).︋︋
- **semantic change (minor):** a whitespace-only `--relay` argument is a user
  error; Python raised `IndexError` on the empty token list.﻿﻿

## Surge configuration (`src/surge`)

- **bugfix A1:** profile updates are now a **merge inside managed-block
  markers** (`# >>> surgechain managed block` …⁫⁫ `# <<<`).⁫⁫ Python rewrote the
  entire file from a template,︇︇ destroying unrelated user settings.⁬⁬ Unrelated
  lines survive byte-for-byte (CRLF endings included);‬‬ a legacy marker-less
  Python-generated profile is taken over without duplicating entries;︆︆
  `tun-excluded-routes` is MERGED into the user's existing line with dedup
  (Python replaced it);‬‬ re-running the merge is idempotent (byte-identical);
  the banner is deterministic (no timestamp).
- **bugfix A2:** the profile is written atomically (temp file + rename);︆︆ the
  file mode is preserved but never wider than 0600 (the profile embeds the
  WireGuard private key and the NodeMaven password);︅︅ a stamped backup keeps
  the original mode.⁫⁫ New files are created 0600.︍︍
- **improvement E4:** `remove_managed` strips the managed markers,‭‭ legacy
  Python artifacts and the relay /32 from the user's route line.⁮⁮
- **improvement:** input validation — relay IPv4 must parse,︂︂ ports must be
  non-zero, the proxy name must be non-empty.‪‪
- Known limitations (stated honestly): old relay /32s accumulate in the
  user's route line across rotations (harmless Mullvad IPs);︅︅ a user `FINAL`
  rule shadows the managed `FINAL,Mullvad` (warned, never reordered);
  taken-over `dns-server`/`ipv6` are NOT restored by `remove_managed` (the
  backup holds the originals);﻿﻿ legacy banner comments and old-relay
  `IP-CIDR,DIRECT` rules remain.

## CLI + state (`src/cli`,︌︌ `src/commands`,︌︌ `src/state`,︌︌ `src/main`)

- **bugfix A5:** `state.json` is written atomically (temp + rename + fsync)
  at 0600 inside a 0700 directory.⁯⁯ Python wrote non-atomically and chmod'ed
  *after* the write — a crash mid-write corrupted the state and left a window
  where the private key was world-readable.︆︆
- **bugfix A13:** every command returns `Result`;‪‪ only `main` maps errors to
  exit codes (errors 1, failed `verify` 2, as Python). `die()`/`SystemExit`
  from deep inside library functions is gone.‬‬
- **semantic change A7/A8 (CLI surface):** `evict` requires an explicit
  `--device-id` or `--name` (they conflict) **and** `--yes`;‬‬ the implicit
  "newest" default is removed.‎‎ `setup --yes` now defaults to FALSE and a full
  account additionally needs `--evict <id-or-name>`;​​ Python's `--ask` flag is
  gone. `devices` no longer prints "newest (the one that gets evicted)".
- **preserved:** all ten Python subcommands (setup rotate relay verify
  devices evict locations show service bridge),︋︋ flag names/defaults, env
  fallbacks (MULLVAD_ACCOUNT / NODEMAVEN_USER / NODEMAVEN_PASS /
  SURGECHAIN_API_PROXY), TTY-only
  interactive prompts (pipes/cron never hang),⁣⁣ `state.json` field names and
  nesting (an existing Python state loads unchanged),‍‍ probe-before-profile
  ordering, quick-verify semantics, rotate/relay rewriting the configured
  profile, `show` redaction by default (`--secrets` to reveal), the
  `--api-proxy` hint on network failures.︂︂
- **preserved Python quirk (deliberate):** `rotate` rebuilds targeting
  options from the flags of THAT invocation — options not repeated fall back
  to defaults, not the previous session's values.⁤
- **bugfix A4 (final sweep):** `relay` without `--tcp-ports` keeps the
  configured ports (Python's argparse default silently reset them);︄ `setup`
  still defaults to 443,︍80,5001 at runtime.‬
- **improvement E9 (partial):** `verify --tcp-only` — non-destructive TCP
  liveness check, no handshake/session takeover.
- **improvement:** clap replaces argparse — `--filter` choices
  (medium/low/high/none) and the evict target conflict are enforced at parse
  time; invalid/zero ports are user errors in place of tracebacks;‬‬ missing
  state gives the "run `setup` first" hint, corrupt JSON a user error naming
  the path (never the contents);⁢⁢ `Debug` impls redact the private key,⁫⁫
  NodeMaven password/base user and account number.︇︇
- **known difference:** interactive secret prompts disable echo via
  best-effort `stty -echo` (no termios dependency);⁮⁮ if echo cannot be
  disabled the prompt refuses rather than read a password in the clear.‎‎
  `bridge` stops on SIGINT via the default handler (OS closes the sockets);‬‬
  Python caught KeyboardInterrupt and closed explicitly.︆︆
- `service` is an honest stub until slice 12: each action errors with
  guidance instead of pretending to work;︃︃ `setup --install-service`
  propagates that error after the state is saved.⁮⁮ The macOS auto-restart of
  an already-installed agent (setup/relay) wires up in slice 12.︅︅

## LaunchAgent / service (`src/service`)

- **bugfix A6:** `service stop` now uses `launchctl bootout`.︄︄ Python sent
  `launchctl kill TERM` under `KeepAlive=true`,‌‌ so launchd restarted the job
  immediately — "stop" never stopped anything.⁭⁭ `start` bootstraps a bootout'd
  job (kickstart fallback when already loaded);︂︂ `restart` uses `kickstart -k`.︅︅
- **improvement D15:** `ProcessType=Background` (Python: Interactive, which
  claims UI scheduling priority for a background daemon).⁤⁤
- **improvement:** `ThrottleInterval=10` caps crash-loop frequency (part of
  C5; log rotation itself is still not implemented — see limitations).
- **improvement:** the plist runs THIS binary (`current_exe`,⁮⁮ canonicalized),
  not `python + script path`;︌︌ path strings are XML-escaped (Python
  interpolated raw — a `&` in a path produced invalid XML);‍‍ a failed
  `bootstrap` is now an error in place of a warning that let `install`
  "succeed" with no running job.⁮⁮
- **preserved:** label `net.surgechain.udp2tcp`,︈︈ `gui/<uid>` domain,
  `RunAtLoad` + `KeepAlive`,‭‭ `bridge.log` under the state dir,​​ all six
  actions, non-macOS install-skip / ctl-error, the macOS-only auto-restart of
  an installed agent after `setup`/`relay`,‌‌ and the `status` line filter
  (state / pid / last exit / program).
- **known limitations:** `bridge.log` is never rotated (C5 recommendation
  remains); uid comes from `id -u` (no libc dependency);⁫⁫ every launchctl
  interaction is "probable" until tested on a Mac (TEST_PLAN B1). The argv
  planner and plist rendering ARE unit-tested on Linux (9 tests).

## Dependencies

- Removed vs Run-1 scaffold: `hmac`,⁡⁡ `anyhow` (unused).
- Added: `socket2` (keepalive tuning; already in the lockfile via reqwest),⁫⁫
  `unicode-normalization` (slug/NFKD parity with Python).⁬⁬
- reqwest (blocking, rustls, socks, json) replaces the hand-written
  HTTP/1.‭1 + CONNECT + SOCKS5 + TLS stack;​​ maintained crypto crates replace
  hand-written primitives (see above).

## Slice 13 — final sweep (Run 5)

- Added `README.md` (build/install, all ten commands with examples,︋ environment
  variables, macOS caveats, security guidance) and `AUDIT_REPORT.md` (every
  audit finding mapped into: bugs fixed / improvements without a bug / known
  limitations).
- Corrected the slice-11 quirk bullet above: A4 is fixed,︃ `relay` keeps ports.
- Packaging: source tarball includes `legacy/` (redacted) because
  `tests/surge.rs` embeds `legacy/Test.conf`;︈ only `target/`,︍ `.git/` and
  `__pycache__` are excluded.

## Completion

All slices are ported — no stubs remain.‎ See `AUDIT_REPORT.md` for the
three-category final report and `HANDOFF/FINAL.md` for the handoff summary.︇
Anything not runtime-proven in the sandbox is labelled and listed with exact
user steps in `HANDOFF/TEST_PLAN.md`.︋
