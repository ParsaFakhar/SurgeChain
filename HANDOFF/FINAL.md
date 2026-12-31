# FINAL — SurgeChain 2.3.0, run 38 (2026-12-30)

Chain: app → Surge VIF → NodeMaven residential (UK/BT) → Mullvad WireGuard
→ local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS target; Linux
is the CI/sandbox platform. Run 38 reopened the run-36 PROJECT COMPLETE
with the user's field transcripts + three new demands.

## Run 39 addendum (2027-01-01) — notes reconciliation, no code change

The user replaced LAST_RUN.md (f079193) with a note granting full authority
to resolve the conflicting md notes left by runs 37–38. Slice 62 (docs-only)
reconciled them: removed the stale duplicate "USER actions … A–M" paragraph
in STATE NEXT ACTION (a run-37 leftover contradicting the current A–N / 393),
and corrected the "password still in LAST_RUN" wording below — the CURRENT
LAST_RUN.md is clean (0 credential tokens, verified); the secrets remain only
in git history. Baseline re-verified green on the unchanged code (fresh
rustup stable 1.101.0; cc + pgrep; build OK, 393/0, clippy -D warnings exit 0,
fmt exit 0). Code unchanged since slice 58 (run 38); the deliverable below
stands. PROJECT COMPLETE.

## Changelog (run 38; detail in CHANGELOG.md "Run 38")

- Slice 54 — session audit: unchecked range HANDOFF-only (user LAST_RUN
  rewrite + an EMPTY "scrub" commit 04b94e1); baseline re-run green on
  unchanged code (377/0). macOS field bugs verified by code read.
- Slice 55 — three macOS field bugfixes:
  (a) the install unit test compared a raw tempdir path against a
      canonicalized result (`/var/folders` → `/private/var/folders` on
      macOS) — test-only fix;
  (b) `verify` [4/4] "os error 35" (EAGAIN): `udp::check` now tries EVERY
      pinned/resolved candidate through the whole SOCKS5 exchange (a stale
      pin that accepts TCP but never answers falls through), maps
      WouldBlock/TimedOut to an honest "accepted TCP, no answer timeout"
      detail, resets nonblocking after connect_timeout, names the stale pin
      in the hint (+2 tests);
  (c) the API/check fallback label distinguishes "Surge listener answered
      but its tunnel route failed" from "no usable Surge listener".
- Slice 56 — Thunderbird rides the residential exit: default PROCESS-NAME
  rules = Chrome + Thunderbird (include-children), idempotent; --process-rule
  still replaces.
- Slice 57 — full `--proxy host:port:user:pass`: parse the username tokens
  into Location + UsernameOptions; Transport enum (socks5/http, 8080=http)
  + options template persisted (serde defaults for old files); setup uses
  the pasted proxy (--sid wins); rotate keeps the template and swaps ONLY
  the sid (sticky norotate/zip/speed survive); [3/4] check + Surge [Proxy]
  line transport-aware. +11 tests.
- Slice 58 — HTTP-mode UDP/WebRTC: SOCKS5 UDP sibling `<policy>-UDP` on 1080
  (same creds = same exit) + `PROTOCOL,STUN,<policy>-UDP` before the process
  rules; [4/4] dials the SOCKS5 sibling port in HTTP mode. +2 tests.
- Slice 59 — research: no client library makes the TCP/JA4T handshake
  "perfect macOS" through a residential exit (uTLS/curl-impersonate = TLS
  only; the exit's kernel owns the SYN). RUNBOOK §13e + 7 SOURCES rows.
- Slice 60 — "Mullvad didn't connect in Surge" diagnosis (RUNBOOK §9 +
  TEST_PLAN step N).
- Slice 61 — this write-up: RUNBOOK §14, CHANGELOG run 38, FINAL.md,
  SOURCES audit row, STATE.
- Tests: 377 → 379 (55) → 380 (56) → 391 (57) → 393 (58). Run-38 checks on
  Linux (stable 1.101.0, fresh rustup; cc + pgrep; 8 GB / 4 cores): release
  build OK, **393 passed / 0 failed**, clippy `-D warnings` exit 0, rustfmt
  exit 0. No binary deliverable (user builds on macOS; commands below).

Earlier phases (detail in CHANGELOG.md + git): Rust port + security fixes
(2.0.0); saved config + NodeMaven auth (2.1.0); API reachability (2.1.1);
bridge wait/stop (2.1.4); deployment self-check + doctor --fix (2.2.0);
install + verify/setup self-heal (2.3.0); hostile-network robustness, deep
probe, device-slot auto-evict, PATH-shadow defeat, relay/profile atomicity +
corruption recovery, NodeMaven-only-through-Mullvad (runs 16–32); leak guard
(DNS + WebRTC through the UK exit), verify [4/4] UDP-relay check, TLS/TCP
fingerprint research (runs 33–36).

## Root causes of the run-38 field issues

1. **macOS unit-test failure** (`first_on_path_picks_the_earliest_executable_copy`,
   left=/private/var… right=/var…). CONFIRMED: `first_on_path_in`
   canonicalizes (correct — it resolves symlinks so install compares real
   binaries); the test compared the un-canonicalized tempdir path. macOS
   `/var/folders` is a symlink to `/private/var/folders`. Test-only fix.
2. **[4/4] "os error 35" (EAGAIN), run 1 Oslo.** PROBABLE mechanism
   (code-confirmed, live-reproduced only via the offline blackhole test):
   the probe dialed the FIRST TCP-connectable candidate and ran the SOCKS5
   exchange on it only. Run 1 had ONE pinned IP (51.81.116.177) that
   accepted TCP but never answered the greeting → read timeout → EAGAIN →
   mislabeled "no TCP answer". Run 2 had five pins and worked. Fix: iterate
   all candidates through the exchange + honest timeout mapping.
3. **"Mullvad didn't connect in Surge at all" (run 1).** CONFIRMED tool side
   healthy ([1/4] handshake + [2/4] tunnel DNS passed). CONFIRMED run-1
   `doctor --network` found NO Surge listener; run 2 found one. PROBABLE:
   Surge not reloaded/set active on Test.conf after setup (or holding an
   old device key from a prior setup — each setup registers a new key).
   Secondary: a congested Oslo tcp2udp relay (the Berlin switch worked).
   Not reproducible here; RUNBOOK §9 + TEST_PLAN N.
4. **Contradictory fallback label** ("Surge's HTTP proxy answers" then
   "no usable Surge listener"). CONFIRMED: the fallback message was
   unconditional. Fixed to track whether the listener answered.
5. **ips.al/tls "linux/android" on macOS (demand 2).** CONFIRMED (re-confirms
   slice 52): the JA4T TCP-OS guess is the residential exit peer's stack,
   not the Mac's; no client-side library changes it through a terminating
   proxy. The TLS guess (Chromium) is correct end-to-end. RUNBOOK §13e.
6. **Security statement** ("credentials are fake"): UNVERIFIED. The
   real-looking NodeMaven password (6×) + Mullvad account were in the
   run-38 LAST_RUN.md and remain in git HISTORY; the user has since
   replaced LAST_RUN.md (f079193) with a clean note, so the CURRENT file
   no longer holds them (0 credential tokens, verified run 39). The run-38
   "scrub" commit 04b94e1 was empty. Rotation + history purge remain user
   actions. Agent files/replies use placeholders only.

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above (read in the diffs + tests); 393 tests /
  clippy / fmt on Linux 1.101.0; the install-test canonicalization mismatch;
  the udp single-candidate blackhole (offline 127.0.0.2 test); the fallback
  label bug; HTTP/SOCKS5 same-exit (user transcript, 47.157.209.140); Surge
  http/https carry no UDP + PROTOCOL,STUN matcher (official manual);
  proxy TCP substitution (FoxIO primary + scrapfly); uTLS/curl-impersonate
  shape TLS not TCP (secondary trio, consistent with primary).
- PROBABLE: the run-1 [4/4] EAGAIN was a stale single pin (the offline test
  reproduces the mechanism, not the exact gateway); "Mullvad didn't connect"
  = profile-not-active / old key; the residential exit peer's device OS as
  the JA4T source; a congested Oslo relay as a secondary factor.
- UNVERIFIED: everything live on the Mac (TEST_PLAN N) — the install-test
  fix and stale-pin fall-through on real macOS; Thunderbird's real egress IP;
  full --proxy sticky rotate live; Multilogin over HTTP 8080; HTTP-mode
  WebRTC STUN via the SOCKS5 sibling; NodeMaven's UDP source-IP association
  and BND.ADDR behavior; the live DoH egress geo; the dashboard toggle's
  live effect; every launchctl/Surge interaction on real macOS.

## Problems found, still open

- SECURITY (user action): credentials remain in git HISTORY of this PUBLIC
  repo (earlier LAST_RUN.md versions; the CURRENT LAST_RUN.md was replaced
  by the user with a clean note in f079193). Rotate the Mullvad account +
  NodeMaven password, then purge history with `git filter-repo`/BFG (the
  protocol forbids the agent rewriting history). The run-38 "scrub" commit
  04b94e1 was empty.
- The NodeMaven dashboard UDP toggle is a USER action the tool cannot
  perform (Residential & Mobile → Proxy Setup → Authentication → Residential
  card → Protocol SOCKS5 → "Enable UDP support"). Until ON, [4/4] reports
  Refused with the path and the leak guard fail-closes WebRTC UDP.
- The TCP-OS fingerprint mismatch is INHERENT to residential SOCKS5/HTTP
  exits — no client-side lever (RUNBOOK §13b/§13e). Documented, not "fixed";
  UA spoofing refused per the task constraints.
- HTTP-mode non-STUN UDP from a process matched to the http policy is
  REJECTed by the leak guard (fail-closed, no leak); WebRTC STUN rides the
  SOCKS5 sibling. QUIC is blocked by block-quic=adaptive.
- DoH anycast geo is not guaranteed UK even via the UK exit (RUNBOOK §12d);
  TEST_PLAN M.3 measures it.
- The bootstrap exception is permanent: the FIRST setup must dial NodeMaven
  directly (labeled; RUNBOOK §10f); disappears once Surge is up.
- Surge's listener port is hardcoded 127.0.0.1:6152 (checklist §12b).
- Design limit: one TCP connection multiplexes every WireGuard datagram —
  TCP head-of-line blocking + meltdown under load are inherent (RUNBOOK
  §10b/§12a).
- Process lesson (run 38): a parallel "takeover" commit diverged from the
  slice-55 work; merged with a normal merge commit (no force-push, no
  published history rewritten) per the user's full conflict authority. The
  field's macOS-only bugs were invisible to the Linux suite — the install
  test needed canonical-path comparison and the [4/4] probe needed a
  multi-candidate blackhole test to catch what the live Mac showed.

## Sources

HANDOFF/SOURCES.md run-38 rows: scrapfly TCP/IP-fingerprint guide, FoxIO
JA4T (re-confirmed), the uTLS/curl-impersonate secondary trio (trueguard,
deveshshetty, systemshardening), Surge policies/http.html (http/https no UDP;
h2-connect RFC 9298), Surge rules/protocol-and-network.html (PROTOCOL,STUN),
the user field transcript (HTTP/SOCKS5 same exit; [4/4] run-2 UDP≠TCP both
GB; macOS install-test failure; run-1 EAGAIN), and the run-38 audit row.
Earlier rows: NodeMaven SDK/auth/UDP/sticky/filter docs, Surge manuals,
Mullvad guides, the run-36 whoami wire-format hexdump, reqwest#2947, etc.

## Everything still untested

HANDOFF/TEST_PLAN.md A–N. New in N (run 38): the macOS install-test fix and
[4/4] stale-pin fall-through on real macOS; Thunderbird's egress IP matching
Chrome's; full --proxy sticky rotate keeping zip/speed/norotate live;
Multilogin over HTTP 8080 reaching the UK exit; HTTP-mode WebRTC STUN riding
the SOCKS5 sibling :1080; the "Mullvad didn't connect" diagnosis. A–M carry
the earlier live items (launchd self-heal, live API, install/PATH, the full
macOS suite, live chain smoke, DNS diagnostics, --dns-fallback, GUI-vs-daemon,
deep probe, auto-evict, run-24/25/31/32 fixes, leak guard + [4/4] + fingerprint
expectations). Real hostile-network filtering and throughput are measurable
only on the user's network.

## Deliverable

Per the task: no binary — the user builds on macOS. `main` builds clean
(Linux-verified, 393/0; macOS steps in TEST_PLAN C/D/N). Exact commands:

```bash
git clone https://github.com/ParsaFakhar/SurgeChain.git && cd SurgeChain   # or git pull
cargo build --release
cargo test --release                      # expect 393 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

# SOCKS5 (as before) OR the full proxy string (HTTP 8080 for Multilogin):
surgechain setup \
  --proxy 'gate.nodemaven.com:8080:<USER>-country-gb-zip-DH4-sid-<13chars>-speed-fast-norotate-true:<PASS>' \
  --mullvad-account '<16 digits>' \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service
# Surge: reload Test.conf, set it active, Enhanced Mode ON; quit the Mullvad app.
surgechain verify                         # [1/4]..[4/4]
surgechain rotate                         # new sid; zip/speed/norotate KEPT
```

Outstanding USER actions: macOS build + TEST_PLAN A–N; NodeMaven dashboard
"Enable UDP support" toggle; credential rotation + history purge.

PROJECT COMPLETE.
