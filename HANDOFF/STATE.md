# Project State

Run: 2

## Environment (rebuilt this run; does NOT survive between runs)
- rustup-init via python3 urllib -> Rust 1.100.1 at $HOME/.cargo/bin (HOME=/tmp).
  `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.
- gcc 12 via `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.
- clippy + rustfmt installed via `rustup component add clippy rustfmt` (this run).
- python3 = /usr/bin/python3 (3.11). node v20.20.2. No macOS here.
- Repo cloned to ./project at fb5acdb ("Initial commit: Rust port ..."). Run-1 work
  WAS committed and pushed by the user; old STATE.md claiming "nothing committed"
  was stale. HANDOFF/ now lives INSIDE project/ (correct location).

## Slices (statuses corrected against real files, per LAST_RUN.md section 0)

1. DONE  Audit -> HANDOFF/AUDIT.md (has mojibake, see H2).
2. DONE  Research -> HANDOFF/SOURCES.md. Do not re-fetch recorded URLs.
3. DONE  Scaffold builds. NOTE: src/main.rs is still a println stub; real CLI in slice 11.
4. DONE  Crypto KATs green (hash/kdf/aead/x25519, util, wg::message, wg::tai64n, wg::probe).
5. DONE  WireGuard handshake: cargo test --lib = 65 pass / 0 fail (was 49+8).
         Applied ALL of LAST_RUN section 3:
         - 3a: reference vector REGENERATED from legacy/surgechain.py with sc.tai64n
           monkeypatched to fixed bytes (old vector had nanos=123456716 from float64).
           New vector pasted as ONE string. Common prefix with old ends at byte 88,
           exactly as predicted.
         - 3b: Responder first mix fixed to se = static_keypair.dh(parsed.ephemeral).
         - 3c: Initiator/Responder split into send_counter + ReplayWindow (2048-bit
           sliding bitmap, shared struct in handshake.rs). open_transport now
           requires receiver == own sender index ONLY. Responder also got replay
           protection + receiver check. sender==0 now accepted (legal per spec).
           Send counters error at u64::MAX instead of wrapping (nonce reuse).
         - 8 new tests added (independence, reorder, window edge, wrong receiver,
           index 0, responder replay, 2 ReplayWindow unit tests).
         - message.rs: added transport_offset module. Cargo.toml: removed unused
           hmac + anyhow deps.
         Files edited: src/wg/handshake.rs, src/wg/message.rs, Cargo.toml.
         Plus a test bug: responder_sees_the_initiators_static_key asserted
         remote_index without consuming the response; now it completes the handshake.
6. DONE  UDP-over-TCP shim: src/tun/{mod,framing,peers}.rs + tests/shim.rs.
         Bounded mpsc + try_send drops; writer thread w/ write timeout (partial
         frame => connection torn down, never reused); supervisor redials off
         the packet path w/ port rotation + 0.2->5s backoff; reader per conn
         w/ read timeout + generation guard; zero-length frames rejected
         (bad_frames stat); keepalive 60s via socket2 (already in lockfile);
         atomic stats incl. dropped; idle close waits for next packet (lazy
         dial). Session-index routing preserved incl. 64/32 insertion-order
         eviction. 8 loopback integration tests + framing/peers unit tests.
         NOTE: a parallel-run hang was investigated via /proc forensics: root
         cause was the TEST (server.join on a never-contacted accept + tight
         UDP flood dying in kernel buffers), NOT the shim. Write timeout
         verified in isolation. Tests fixed; 3 consecutive full runs green.
7. TODO  SOCKS5 via reqwest + fake-server tests. src/nodemaven.rs empty.
8. TODO  Mullvad API client. src/mullvad/mod.rs empty.
9. TODO  Relay selection. src/relay.rs empty.
10. TODO  Surge config merge. src/surge/mod.rs empty.
11. TODO  CLI wiring + state. src/cli.rs, src/commands/mod.rs, src/state.rs, src/main.rs stubs.
12. TODO  LaunchAgent/service. src/service.rs empty.
13. TODO  Final sweep: clippy, README, CHANGELOG, audit report, HANDOFF/FINAL.md.

## Hygiene items from LAST_RUN section 7 (do early)
H1. DONE  Redacted 32 credential occurrences across 9 legacy files (incl.
          surgechain.py usage example + README + 3 test files; tests assert on
          the values, so substitution was global and consistent). Sample WG
          keypair -> obviously-fake base64(range(32)) pair. Legacy suite re-run:
          all 6 files FAILURES: 0. __pycache__ removed. CHANGELOG note pending
          (slice 13). User MUST still rotate creds: git history keeps them.
H2. DONE  Verified: NO mojibake in the committed tree (grep for the signatures
          is empty; the user's commit normalized encoding). Remaining non-ASCII
          is legitimate UTF-8 (em-dash, section sign, arrows, check/step glyphs)
          and matches the original Python UI (74 glyph lines). Kept as-is.
H3. DONE  HANDOFF/ is inside project/ (user fixed it between runs).
H4. DONE  HANDOFF/TEST_PLAN.md created this run (expand as slices land).
H5. Keep untested labels: hijack_dns acceptance, NodeMaven UDP ASSOCIATE, all macOS.

## NEXT ACTION
Slice 7: NodeMaven SOCKS5 (src/nodemaven.rs): username builder (fix A9
base-strip regex), reqwest-based SOCKS5 client + fake-server tests.
Slices 1-6, H1, H2 DONE; do not redo. Full suite: 74 lib + 8 shim green x3.

## Decisions carried forward (LAST_RUN sections 4-6 remain binding)
- Mullvad API endpoints verified live 2026-12-18; ports 80/443/5001; u16 BE framing.
- MTU 1280 fine; dns-server in [WireGuard] essential; no underlying-proxy on WG policy.
- 10.64.0.1 not a leak; real issues are resolver/egress geo mismatch + fail-closed.
- NodeMaven base-strip regex missing -ttl-/-ipv4-/-speed-/-norotate- is the one bug.
- Python crypto correct; do not invent defects. reqwest replaces the hand-written HTTP/SOCKS5 client.
- Eviction: never automatic; explicit --yes + target; prefer --reuse-device.
- Surge updates = merge inside managed-block markers; keep state.json field names.
- Probe: disruptive default kept + TCP-only mode; cookie support implemented.
- Responder stays pub, documented as protocol-test counterparty (NOT feature-gated:
  integration tests in slice 6+ use it; never wired into the CLI). Decision recorded.
