# LAST_RUN.md — Run 2 cut off by usage limit (not a crash)

## 0. Read this first
- **STATE.md is stale.** Last written after slice 6; its NEXT ACTION says slice 7.
  Slice 7 is DONE. True status is in §2 below. Same failure mode as Run 1.
- **Nothing in Run 2 was committed.** No git add/commit was run. The pushed branch
  is still `fb5acdb` ("Initial commit: Rust port..."), which contains Run 1 only.
  Verify the working tree against §2 before trusting either. If the Run 2 files
  are absent, the workspace was not pushed — say so and stop, do not rebuild them.
- Run 1's LAST_RUN §2 ("nothing committed, upstream d8eecdf") was already wrong:
  Run 1's work WAS pushed as fb5acdb. HANDOFF/ now correctly lives inside project/.
- The remote repo is **SHA-256**. `git clone` inherits it. Never `git init` here
  without `--object-format=sha256` or pushes will be rejected.

## 1. Environment — rebuilt every run, does not survive
- HOME=/tmp. No cargo/rustc/gcc/curl/wget preinstalled.
- rustup-init via `python3 -c "import urllib.request; urllib.request.urlretrieve(...)"`,
  then `-y --default-toolchain stable --profile minimal --no-modify-path` -> Rust 1.100.1.
  `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.
- `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.
- **Run 2 also installed clippy + rustfmt** (`rustup component add clippy rustfmt`).
  Run 1's "no clippy available" note no longer applies. Re-add them.
- `cargo clippy --fix` needs **`--allow-dirty --allow-no-vcs`** here even though
  project/.git exists.
- **`pgrep`/`pkill` do not exist.** Scan `/proc/[0-9]*/comm` instead.
- Always wrap `cargo test` in `timeout 120`. A timed-out shell call leaves orphan
  test binaries running; kill them via /proc before re-running.
- Importing legacy/surgechain.py recreates `legacy/__pycache__` (which contains
  credentials in bytecode). `rm -rf legacy/__pycache__` after any Python import.

## 2. True status — do NOT redo
Slices 1-7 DONE, H1-H4 DONE. Slices 8-13 TODO.
Last full `cargo test`: **83 lib + 8 shim + 5 socks5 = 96, all green.**

- **Slice 5 (WireGuard) DONE.** All three Run-1 diagnoses were correct:
  - 3a: reference vector regenerated with `sc.tai64n` monkeypatched to fixed bytes
    (plus setting `ini.sender` / `ini.eph_priv` / `ini.eph_pub` directly on the
    WGInitiator instance). Common prefix with the old vector ends at byte 88
    exactly as predicted — the Rust transcript was right, the float-derived
    vector was wrong. Now stored as ONE string literal, not concat! lines.
  - 3b CONFIRMED: responder's first mix was ee, must be se. Fixed to
    `self.static_keypair.dh(&parsed.ephemeral)`.
  - 3c: `highest_counter` split into `send_counter` + a private `ReplayWindow`
    (2048-bit sliding bitmap, `[u64; 32]`, manual `new()`), applied to BOTH
    Initiator and Responder. Receiver check is now strictly
    `header.receiver == self.sender`. Send counters error at u64::MAX rather
    than wrap (nonce reuse). `sender == 0` rejection removed (legal per spec).
  - The 8th failure was a TEST bug, not code: `responder_sees_the_initiators_static_key`
    asserted `remote_index()` without ever consuming the response.
  - message.rs gained `transport_offset {RECEIVER:4, COUNTER:8, PAYLOAD:16}`.
- **Slice 6 (shim) DONE.** src/tun/{mod,framing,peers}.rs + tests/shim.rs (8 tests).
  Bounded sync_channel + try_send (drop+count on full), writer thread with write
  timeout, supervisor redial OFF the packet path (port rotation, 0.2->5s backoff),
  reader per connection with read timeout + generation guard, TICK=250ms, atomic
  stats incl. `dropped`/`bad_frames`, keepalive 60s via socket2, zero-length frames
  rejected but connection kept, idle close -> lazy dial. PeerTable preserves
  Python's insertion-order eviction exactly (re-learning keeps its sequence).
- **Slice 7 (NodeMaven) DONE.** src/nodemaven.rs became src/nodemaven/{mod,countries}.rs.
  countries.rs = 205 entries generated programmatically from Python (do not hand-edit).
  A9 fixed: all 12 param markers stripped. reqwest-based check + tests/socks5.rs.
- **H1 redaction DONE.** 32 credential occurrences across **7** files (surgechain.py
  usage example, README.md, state.json, Test.conf, test_config.py, test_proxy.py,
  test_cli.py). Substitutions: base user -> `user@example.com`, password ->
  `test-password`, sid -> `0000000000000`. Sample WG keypair -> base64(range(32))
  plus its derived public key. All 6 legacy suites re-run: FAILURES: 0 each.
  The 16-digit account in examples is an obvious placeholder; kept.
- **H2 mojibake: NOT NEEDED — Run 1's claim was wrong.** No mojibake exists in the
  committed tree (grep for the signatures is empty). The non-ASCII is legitimate
  UTF-8 (em-dash, section sign, arrows, tau, check/step glyphs) and matches the
  original Python UI. Decision: KEEP the glyphs. Do not ASCII-ify.
- **H4** HANDOFF/TEST_PLAN.md created (46 lines).

## 3. Gotchas established the hard way — don't retry
- **reqwest `socks5://` resolves DNS LOCALLY. `socks5h://` sends the domain to the
  proxy.** The fake-SOCKS5 test caught this (server got ATYP=1 IP, not the domain).
  Production uses socks5h to match Python's remote resolution and avoid a local
  DNS leak. **This applies to slice 8's `--api-proxy` too.**
- `unicode_normalization::char::is_combining_mark` — NOT at the crate root (0.1.26).
- `Write` is implemented for `&TcpStream`, so `write_all` needs a mutable *binding*
  of the reference: `let mut w = stream; w.write_all(...)`.
- `cargo fmt` was run across the whole crate once; Run 1 files are now reformatted.
  Two clippy auto-fixes landed: probe.rs collapsible-if, peers.rs `1|2|3` -> `1..=3`.
- Deps: removed unused `hmac` + `anyhow`; added `socket2 = "0.6"` (already in the
  lockfile via reqwest, zero new tree cost) and `unicode-normalization = "0.1"`.
- Editing hazard: `let mut chain = blake2s(CONSTRUCTION); let mut hash = ...` occurs
  TWICE in handshake.rs. The `mut` is only removable in `with_parts`; in
  `consume_initiation` it is required. Use longer context in edit assertions.

## 4. The shim hang — root cause found, do NOT re-debug
Full `cargo test` hung >600s in parallel; shim tests passed single-threaded.
Diagnosed via /proc (thread `syscall` + `wchan`), not guesswork:
- **Hang = a TEST bug.** Test thread was in futex (join); server thread was blocked
  in `accept4` (syscall 288). Under parallel load the shim's dial was starved, the
  queue filled anyway so the assertions passed, then `server.join()` waited forever
  on a server that had never been contacted. The shim itself stopped cleanly.
- **Second symptom = a wrong test premise.** A tight UDP flood dies in kernel socket
  buffers (sendto errors) before reaching the bounded queue: only ~8 datagrams got
  through and loopback TCP absorbed them all, so `dropped` stayed 0.
- **Write timeout is NOT broken.** Verified in isolation: SO_SNDTIMEO readback =
  300ms; ~15 x 60KB writes buffered (~900KB), write 15 took 307ms, write 16 errored
  after 608ms. `write_all` + SO_SNDTIMEO is bounded at roughly 2x timeout per frame.
- Fixes applied: nonblocking accept with an 8s deadline on the test server; spaced
  sends (40 x 60KB, 2ms apart ~= 2.4MB > loopback buffering); 5s wait deadlines.
  Three consecutive full runs green afterwards.
- **This test remains timing-sensitive.** If it flakes on a different kernel with
  larger autotuned buffers, revisit the send volume first — not the shim.

## 5. Still-binding facts from Run 1 (do not re-research; URLs in SOURCES.md)
- Mullvad endpoints all valid (live-probed 2026-12-18); tcp2udp ports 80/443/5001;
  framing = u16 big-endian length prefix.
- MTU 1280 is Surge's documented default, not a bug. `dns-server` inside
  `[WireGuard ...]` is what makes it a general proxy policy — essential, keep.
  No `underlying-proxy` on the WireGuard policy (would loop).
- 10.64.0.1 is NOT a DNS leak. Real issues: resolver path != egress path (geo/CDN
  mismatch), hardcoded resolver fails closed, `ipv6=false` makes self-ip-v6 inert.
- NodeMaven grammar, `-filter-medium-speed-fast`, ttl 500 -> "8m20s", 13-char SID
  all match official docs. A9 was the only real bug there.
- The Python crypto is correct. `kdf(c,Q,3)` is MixKeyAndHash, not an error.
- `hmac::Hmac<Blake2s256>` does not compile (Lazy buffer kind); HMAC-BLAKE2s is
  hand-written and pinned by 4 CPython KATs. A 16-byte keyed BLAKE2s is not a
  truncated 32-byte one — use `Blake2sMac<U16>`.

## 6. Decisions carried forward — do not undo without saying so
- Device eviction: never automatic; explicit `--yes` + explicit target; prefer
  `--reuse-device`. (slice 8, not yet implemented)
- Surge profile updates = MERGE inside `# >>> surgechain managed block` markers,
  preserving unrelated lines byte-for-byte; merge `tun-excluded-routes`, don't
  replace. (slice 10, not yet implemented)
- Keep the Python state.json field names so an existing state file loads.
- Probe: keep the disruptive handshake probe as default, add a TCP-only mode.
  Cookie (type 3) support already implemented.
- `Responder` stays `pub`, documented as a protocol-test counterparty, never wired
  into the CLI. Deliberate, recorded.

## 7. Outstanding debt
1. **CHANGELOG.md does not exist.** Deliberate behaviour changes already made and
   needing entries: SID/country/base input validation added in slice 7 (Python did
   not validate); `sender == 0` now accepted; zero-length frames rejected instead
   of forwarded; credentials redacted in legacy samples; deps added/removed.
   Plus the pending eviction and Surge-merge semantic changes.
2. **Slice 7 was never linted or formatted.** The last command was `cargo test`.
   Run `cargo clippy --all-targets -- -D warnings` and `cargo fmt` before slice 8.
3. TEST_PLAN.md has not been updated with slice 6/7 results.
4. `nodemaven::check` builds its own reqwest client. Slice 8 should factor the
   shared HTTP/proxy client into `src/net/mod.rs` (still a placeholder) rather
   than duplicating it. Preserve Python's scheme-less `--api-proxy` -> `http://`
   defaulting, and use **socks5h** for SOCKS proxies.
5. `nodemaven::classify` matches on error substrings — fragile across reqwest
   versions. Tests are deliberately loose about wording. Known limitation.
6. Still stubs: cli.rs, commands/mod.rs, main.rs (println), mullvad/mod.rs,
   net/mod.rs, relay.rs, service.rs, state.rs, surge/mod.rs.
7. **User action, still outstanding:** rotate the NodeMaven password and delete /
   re-register the Mullvad device. Redaction does not un-leak git history.
8. Untested, must stay labelled untested: `hijack_dns` acceptance, NodeMaven
   UDP ASSOCIATE, everything macOS.

## 8. NEXT ACTION
Lint+fmt slice 7, update STATE.md to Run 3 with the statuses above, then slice 8:
Mullvad API client in src/mullvad/mod.rs (serde models, token/me/devices/create/
delete/replace_key/relays, explicit-confirm eviction, fixture-based parsing tests).
Do not swallow HTTPError in `me()` — that is audit A15.