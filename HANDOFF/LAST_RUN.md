# LAST_RUN.md — Run 4 cut off by usage limit (not a crash). Run 5 = FINAL session.

## 0. Read this first
- Run 4 finished slices 10, 11, 12 and ALL of slice 13's code. Only docs, the release
  build and packaging remain (§4). STATE.md is accurate except the 4 stale spots in §4.1.
- Nothing was committed by the agent. I pushed the Run-4 workspace. Do the ONE marker
  check in §1, then TRUST §2 — every item there was confirmed by running code in Run 4.
  Do not re-verify, re-test, re-read or re-debug anything listed in §2.
- Exactly ONE test/clippy/fmt gate this whole session (§4 step 7). Run 4's many gates
  were per-slice protocol gates; only one slice is left, so only one gate is owed.
- Repo is SHA-256. Never `git init` without `--object-format=sha256`.

## 1. Marker check (one call) + environment rebuild
Markers (all must hit; if absent the workspace was not pushed — say so in one line, stop):
- src/state.rs exists; src/cli.rs contains `Box<SetupArgs>` and `tcp_only`;
  src/commands/mod.rs contains `tcp_liveness` and `A4 fixed`;
  src/service.rs contains `argv_for` and `bootout`; tests/state.rs has 10 `#[test]`;
  CHANGELOG.md has a "LaunchAgent / service" heading; STATE.md says "Run: 4";
  README.md does NOT exist yet (that is owed work, not a missing push).
Environment (does not survive; rebuild once):
- HOME=/tmp. rustup-init via python3 urllib from
  https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init,
  `-y --default-toolchain stable --profile minimal --no-modify-path` -> Rust 1.100.1.
  `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.
- `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`;
  `rustup component add clippy rustfmt`.
- Cold builds: `cargo test --no-run` with a long timeout first, then wrap test RUNS in
  `timeout 120`. No pgrep/pkill (scan /proc). `rm -rf legacy/__pycache__` after any
  Python import. python3 3.11.2, node v20.20.2. No macOS.

## 2. CONFIRMED in Run 4 — do NOT re-check / re-test / re-read / re-debug
- Surge merger is CORRECT. All three Run-3 fixes verified present (general_has_key;
  append_managed separator INSIDE markers; single wrap per insertion path). count_key
  test fix landed. Idempotence, legacy takeover, route merge, permissions all proven.
  FIVE managed-marker regions per merged profile (banner/General/Proxy/WG/Rule) is BY
  DESIGN, not duplication. Never re-debug the merger.
- Shim roundtrip flake: root cause CONFIRMED — src/tun/mod.rs reader does udp.send_to
  BEFORE stats.down.fetch_add, so an immediate assert races the counter. Test now polls
  wait_for(5000) like its siblings; implementation unchanged and correct (stats are
  advisory). Flood test is timing-sensitive. If either flakes once, rerun
  `cargo test --test shim` only — do not touch src/tun.
- State layer proven: Python field-name parity + lossless round-trip, 0600 file/0700 dir,
  wide-file tightening, no temp leftovers, missing/corrupt-file user errors, expanduser.
  `username` is intentionally VISIBLE in Debug/show (it embeds base_user; Python parity).
  Do not "fix" that; the test asserts the base_user FIELD is redacted instead.
- CLI proven by unit tests: Python defaults, --yes defaults FALSE, evict target conflict,
  --filter choices, closed service-action set, show redacts by default. Exit codes
  verified: errors 1, verify-fail 2, evict-without-target 1, service-non-mac 1.
  SURGECHAIN_API_PROXY env fallback is wired (Python _api_proxy parity).
- service.rs: argv planner + plist rendering unit-tested on Linux (stop/uninstall=bootout
  A6, restart=kickstart -k, install=bootstrap gui/<uid>, Background, ThrottleInterval 10,
  current_exe not python, XML-escaped). ALL launchctl runtime behaviour is UNVERIFIED
  (Mac step B1) — do not attempt launchctl on Linux. install skips non-mac exit 0.
- A4 is FIXED and pinned by 2 CLI tests: `relay` without --tcp-ports KEEPS configured
  ports; setup applies 443,80,5001 at runtime. `verify --tcp-only` is implemented
  (plain TCP connect per port, no handshake/data) and was LIVE-PROBED: TCP 443, 80 and
  5001 all reachable on 176.125.235.72, exit 0 (sandbox has outbound network). Do not
  re-probe. That is liveness only — a live WG handshake is still "probable" (B6).
- Final Run-4 gate ALREADY GREEN: **185 = 137 lib + 13 mullvad + 8 shim + 5 socks5 +
  10 state + 12 surge**, clippy -D warnings clean, fmt clean, debug build OK. The single
  Run-5 gate must reproduce exactly this; no exploratory runs before it.
- HANDOFF/AUDIT.md (156 lines) and SOURCES.md (53) were FULLY read in Run 4. The complete
  findings→category map is in §5 below — write AUDIT_REPORT.md from it. Open AUDIT.md at
  most once, only if you need an exact quote/line number.
- Do NOT re-read legacy/surgechain.py (everything needed is ported and documented).
  Do NOT re-run the legacy Python suite (Run 2: FAILURES 0; legacy unchanged since).
  Do NOT redo the dry-run smokes (setup/rotate/show/verify/evict/service all passed;
  /tmp scratch dirs are gone anyway). Do NOT re-probe Mullvad endpoints (SOURCES.md).
- CHANGELOG tail corruption was already repaired; entries for slices 1–12 exist.
- nodemaven::classify substring matching = known limitation; leave it, keep loose tests.
- Binding gotchas: integration tests see ONLY dev-deps + lib (no clap/serde_json/base64 —
  such tests are unit tests inside modules). Edit scripts must assert count==1 BEFORE
  writing; rustfmt RESHAPES Rust targets, so grep the CURRENT text before editing (this
  bit Run 4 twice; failed asserts wrote nothing). `$B ... | tail; echo $?` reports TAIL's
  exit code — check exit codes without a pipe. clap: use .err().expect(), not
  unwrap_err() (needs Debug); big subcommand variants are Boxed (large_enum_variant).

## 3. CRITICAL packaging correction (overrides STATE slice-13)
STATE says to exclude legacy/ from the deliverable — WRONG. tests/surge.rs contains
`include_str!("../legacy/Test.conf")`; excluding legacy/ breaks `cargo test` in the
package. The working-tree legacy files are REDACTED (Run 2, H1); the leaked originals
live only in git history, which is excluded via .git. INCLUDE legacy/. Exclude only
target/, .git/ and __pycache__.

## 4. Remaining work (slice 13) — do exactly this, in order
1. Fix the 4 stale doc spots (grep first; assert count==1):
   a. CHANGELOG slice-11 bullet starting "- **preserved Python quirks (deliberate):**"
      currently also says relay always resets the port list. Replace it with:
      rotate-only quirk bullet + "**bugfix A4 (final sweep):** relay without --tcp-ports
      keeps the configured ports (Python's argparse default silently reset them); setup
      still defaults to 443,80,5001 at runtime" + "**improvement E9 (partial):**
      verify --tcp-only — non-destructive TCP liveness, no handshake/session takeover".
   b. STATE decisions line "- rotate/relay Python quirks preserved (... relay resets
      port list) ..." -> rotate-only; A4 FIXED in final sweep.
   c. STATE slice-11 entry wording "rotate/relay Python quirks preserved" -> rotate only.
   d. STATE slice-13 + NEXT ACTION: replace the exclude-legacy instruction with §3.
2. Write README.md (confirmed absent): build/install (cargo build --release), the ten
   commands with examples, env vars (MULLVAD_ACCOUNT, NODEMAVEN_USER, NODEMAVEN_PASS,
   SURGECHAIN_API_PROXY), macOS notes (Surge Mac >= 6.11 for block-quic=adaptive;
   launchctl behaviour probable -> TEST_PLAN B1/B2), security (rotate the leaked creds;
   --nm-pass discouraged in favour of env/prompt; show --secrets), limitations ->
   AUDIT_REPORT.md. ~150 lines.
3. Write AUDIT_REPORT.md at the repo root: three categories, EVERY finding mapped using
   §5. Never reproduce credential values.
4. CHANGELOG final pass: replace the "## Not yet ported" section (currently only
   "- README + final audit report (slice 13).") with a completion note pointing at
   AUDIT_REPORT.md and HANDOFF/FINAL.md.
5. TEST_PLAN: append the final entry (185 green; A4 pinned by tests; --tcp-only
   live-probed on 443/80/5001). Section C2's --tcp-only reference is now valid as-is.
6. Write HANDOFF/FINAL.md (changelog summary, root causes, assumptions, problems found,
   sources — include the Run-4 live TCP probe) and rewrite STATE.md whole: Run 5,
   ALL slices DONE. Docs BEFORE checks, per protocol.
7. ONE gate, one command, no stopping at first failure: `cargo build --release` (cold
   LTO build — long timeout, minutes) ; `timeout 120 cargo test --no-fail-fast` (expect
   185) ; `cargo clippy --all-targets -- -D warnings` ; `cargo fmt --check`. No other
   test/lint/fmt runs this session. Shim flake once -> rerun that binary only. Style nit
   -> auto-fix + rerun only the failed command.
8. Package at the WORKSPACE ROOT:
   `tar -czf surgechain-2.0.0-src.tar.gz --exclude=project/target --exclude=project/.git
   --exclude='*__pycache__' project` (relative paths; legacy INCLUDED per §3).
   present_file the archive. End with the line "PROJECT COMPLETE".

## 5. Findings -> category map (from Run-4's full AUDIT read; use directly)
Category 1 — bugs found & FIXED:
A1 merge-in-markers (surge). A2 atomic write, never wider than 0600, backup keeps mode.
A3 reqwest replaces the reader-discard SOCKS5/HTTP stack. A4 relay keeps ports (final
sweep). A5 state atomic 0600 in 0700 dir. A6 stop=bootout (probable until Mac B1).
A7/A8 explicit target + --yes only, no newest heuristic, devices hint removed. A9 all 12
param markers stripped. A10 bounds-safe DNS parser. A11 odd-length checksum safe.
A12 reqwest status parsing, typed Error::Http, non-2xx errors, no redirects. A13 Result
everywhere, exit codes only in main. A14 cookie type-3 + mac2 retries. A15 me()
propagates. A16 no second eviction round. D4 writer thread + write timeout + bounded
drop queue. D5 supervisor redial off packet path. D6 zero-length frames rejected.
D7 keepalive 60s. D8 atomic stats. D16 strict serde load errors (partial: version field
still unused for migrations). A18 redacted in tree, but see Category 3 (git history).
Category 2 — improvements (no demonstrable bug):
2048-bit replay window both roles + strict receiver check + u64::MAX counter error
(Python receiver had NO replay protection — confirmed); sender==0 legal; low-order DH
rejection; maintained crypto crates pinned to the same KATs + regenerated handshake
vector; hand-written HMAC-BLAKE2s (hmac crate incompatible), 4 CPython KATs,
Blake2sMac<U16>; verify --tcp-only (E9 partial); ProcessType Background + ThrottleInterval
10 (D15); plist runs current_exe, XML-escaped, bootstrap failure = error; validation
(account digits, pubkey b64-32, device-id percent-encoded, non-zero ports, relay IPv4,
proxy name); clap parse-time choices/conflicts; redacted Debug impls; injected RNG +
whitespace-only location error; deterministic banner, remove_managed, route merge+dedup;
UA on NodeMaven check; pooling; socks5h; Python proxy port defaults 8080/1080 kept.
Category 3 — known limitations / outstanding:
A17 cleartext SOCKS5 auth (by design; socks5-tls unverified). USER ACTION: rotate the
NodeMaven password + re-register the Mullvad device (git history keeps the originals).
B3 hijack_dns acceptance unverified. B9 adaptive needs Surge Mac >= 6.11. B12 NodeMaven
UDP ASSOCIATE unverified. B6 live WG handshake unvalidated (TCP liveness only). C1/E6
keystore opt-in not implemented. C2 --nm-pass visible in ps/history. C3 <=400-char error
body could echo the account (low). C4 username printed/stored (Python parity). C5
bridge.log unrotated. C6 show --secrets no warning. D1 resolver/egress geo mismatch.
D2 10.64.0.1 hardcoded fail-closed. D3 ipv6=false makes self-ip-v6 inert (preserved).
D9 state+profile not one transaction (atomic writes + backup + idempotent re-run
mitigate). D10 sleep(1) probe race preserved. D11 disruptive probe default kept
(--no-wg-check / --tcp-only mitigate). D12 HOL blocking inherent. D13 Python pps ceiling
unmeasured; Rust removes the interpreter ceiling. D14 IPv4-only dial preserved. E8
--json not implemented. rotate flags-not-repeated -> defaults preserved. Merge residue:
old relay /32s accumulate (harmless), user FINAL shadows managed FINAL (warned),
taken-over dns-server/ipv6 not restored by remove_managed, legacy banner/old DIRECT
rules remain. bridge SIGINT = default handler. stty echo-off best-effort. ALL launchctl
runtime probable (B1). Surge profile load untested (B2). Live device create/delete/
replace untested (C1). nodemaven::classify substring fragility. Shim tests
timing-sensitive. B1/B2/B4/B5/B7/B8/B10/B11/B13 were confirmed OK and preserved — do not
"fix" them (MTU 1280, dns-server in [WireGuard], no underlying-proxy on WG, framing,
NodeMaven grammar, loop prevention).

## 6. NEXT ACTION
§4 in order. Do not redo slices 1–12. Do not re-verify §2. One gate. Then package,
present, "PROJECT COMPLETE". Do not ask me anything.