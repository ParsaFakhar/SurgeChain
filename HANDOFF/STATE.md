# Project State

Run: 3

## Environment (rebuilt this run; does NOT survive between runs)
- HOME=/tmp. No cargo/rustc/gcc preinstalled. rustup-init via
  `python3 -c "import urllib.request; urllib.request.urlretrieve('https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init','/tmp/rustup-init')"`
  then `chmod +x` + `-y --default-toolchain stable --profile minimal --no-modify-path`
  -> Rust 1.100.1. `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.
- `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.
- `rustup component add clippy rustfmt` (needed every run).
- `cargo clippy --fix` needs `--allow-dirty --allow-no-vcs` even though project/.git exists.
- `pgrep`/`pkill` do not exist; scan `/proc/[0-9]*/comm`. Wrap test RUNS in `timeout 120`
  (cold builds: `cargo test --no-run` first with a long timeout, then run).
- Importing legacy/surgechain.py recreates legacy/__pycache__ (credentials in bytecode);
  `rm -rf legacy/__pycache__` after any Python import.
- Repo object format is SHA-256; never `git init` without `--object-format=sha256`.
- python3 3.11.2, node v20.20.2. No macOS here.

## Repo status
- Cloned at `2fffa5d "run 2"` — the user DID push the Run-2 workspace (LAST_RUN §0's
  worry resolved; all Run-2 markers verified present). Run-3 work is NOT committed
  (no push access); the user downloads the workspace and pushes it themselves.
- The user's uploaded .txt attachment was GitHub UI boilerplate — irrelevant, ignored.

## Slices
1. DONE  Audit -> HANDOFF/AUDIT.md (A1-A18, B, C, D, E; labels binding).
2. DONE  Research -> HANDOFF/SOURCES.md. Never re-fetch recorded URLs.
3. DONE  Scaffold. src/main.rs still a println stub; real CLI in slice 11.
4. DONE  Crypto KATs (hash/kdf/aead/x25519, util, wg::message/tai64n/probe).
5. DONE  WireGuard handshake (responder se-mix fix, regenerated vector, ReplayWindow
         on both roles, receiver==own sender, u64::MAX counter error, sender==0 legal).
6. DONE  UDP-over-TCP shim (bounded queue+drop stats, writer w/ timeout, supervisor
         redial off packet path, keepalive 60s, zero-length frames rejected, lazy dial,
         insertion-order eviction). 8 loopback tests. Run-2 hang was a TEST bug — do
         not re-debug; if the flood test flakes elsewhere, revisit send volume first.
7. DONE  NodeMaven (A9 fixed, countries.rs generated — do not hand-edit, socks5h check,
         5 fake-server tests; slug/resolve_country/parse_location/new_sid live here).
         Lint+fmt debt cleared in Run 3.
8. DONE  Mullvad API client (Run 3). Error::Http{status,url,body}+http_status() in
         error.rs (body truncated 400 chars; request bodies/headers never in errors).
         src/net/mod.rs shared reqwest factory: normalize_proxy_url (scheme-less ->
         http://, Python ports 8080/1080, socks5/socks -> socks5h), UA surgechain/VERSION,
         redirect Policy::none, client_with_auth (basic_auth, creds never in URLs).
         src/mullvad/mod.rs: Mullvad (manual Debug REDACTS account+token; digit-validated
         whitespace-stripped account; with_base_url for tests; cached token, 400/401/403
         friendly error; me() PROPAGATES (A15); devices/create(hijack_dns:false)/delete/
         replace_key/relays; non-2xx -> Error::Http; percent-encoded device ids; pubkey
         b64-32 validation; models TokenResponse/Account(max_devices|device_limit,
         0=unset, fallback 5)/Device(id required)/RelayList/Relay/Location).
         register_device(reuse,evict,confirmed): reuse-by-name -> PUT; full slots w/o
         explicit evict+confirm -> actionable error, NO auto eviction (A7/A8); create
         400/409/429 -> guidance, NO second eviction round (A16). evict() by id/name,
         confirmation required. nodemaven::check_with_target uses net::client_with_auth.
         tests/mullvad.rs 13 fake-HTTP tests (deadline-bounded accept, records requests).
9. DONE  Relay selection (Run 3): src/relay.rs pick_relay(&RelayList, Option<&str>,
         &mut dyn RngCore) -> Result<Relay>. Python semantics exact: active-only,
         hostname exact (case-insens), code regex [a-z]{2}-[a-z]{2,4} exact then
         country-prefix, Country[/Region[/City]] city-first via nodemaven helpers,
         same fallback warns, empty pool -> all active, weights max(1,unwrap_or(100)).
         Improvements: Result not die, injected RNG, whitespace-only want -> user error
         (Python IndexError). 15 unit tests (xorshift TestRng + FixedRng; 4000-draw
         weight-bias test). One clippy manual_contains auto-fix landed.
         Suite after slice 9: 112 lib + 13 mullvad + 8 shim + 5 socks5 = 138 green;
         clippy -D warnings + fmt clean. CHANGELOG + TEST_PLAN updated for 8 and 9.
10. IN PROGRESS  Surge config merge (the A1/A2 fix — most valuable behaviour change).
         Inspection phase: read legacy render_conf/write_conf (~L1000-1120) + Test.conf
         + src/util/fs.rs first. Binding decisions: MERGE inside
         `# >>> surgechain managed block` markers; unrelated lines byte-for-byte;
         merge tun-excluded-routes (don't replace); atomic write preserving 0600
         (A2/A5/E5); idempotent re-runs (no duplicates); removable block (E4).
         Planned file order: src/surge/mod.rs (model+render+merge), src/util/fs.rs
         (atomic 0600 write helper if not already there), tests/surge.rs.
11. TODO  CLI wiring + state (keep Python state.json field names; atomic+0600; clap;
         commands setup rotate relay verify devices locations service bridge + evict
         with explicit target + --yes; Python cmd_evict implicit-newest removed).
12. TODO  LaunchAgent/service (bootout/bootstrap not kill TERM; ProcessType Background;
         ThrottleInterval; label net.surgechain.udp2tcp).
13. TODO  Final sweep: clippy, README, CHANGELOG final pass, final audit report
         (3 categories), HANDOFF/FINAL.md, deliverable, "PROJECT COMPLETE".

## Hygiene
H1-H4 DONE. TEST_PLAN.md has results log (section E) + live Device-shape curl steps (C1).
CHANGELOG.md exists with slices 1-9 entries; keep appending per slice.

## Gotchas (binding)
- reqwest socks5:// resolves DNS LOCALLY; socks5h:// sends domain to proxy. Production
  and --api-proxy use socks5h.
- unicode_normalization::char::is_combining_mark (not crate root).
- `Write` for &TcpStream needs a mutable binding; owned TcpStream needs `let mut` for read.
- handshake.rs: `let mut chain = blake2s(CONSTRUCTION)...` occurs TWICE; `mut` removable
  only in with_parts. Use long context in edit assertions.
- hmac::Hmac<Blake2s256> doesn't compile; HMAC-BLAKE2s hand-written, pinned by 4 CPython
  KATs. 16-byte keyed BLAKE2s = Blake2sMac<U16>.
- Python crypto is CORRECT (do not invent defects); kdf(c,Q,3) is MixKeyAndHash.
- serde_json::Map is alphabetically sorted (no preserve_order) — assert bodies with
  .contains, not exact multi-key strings.
- Integration tests can only use dev-deps + the lib crate (serde_json/base64 are NOT
  dev-deps — build JSON fixtures with format!, verify keys via Keypair round-trips).

## Binding facts (Run 1 live probes 2026-12-18; SOURCES.md)
- Mullvad endpoints valid; tcp2udp ports 80/443/5001; framing u16 BE. Relay keys:
  hostname, location, active, weight, ipv4_addr_in, ipv6_addr_in, public_key, daita,
  stboot. Device/me field names beyond Python's usage: UNVERIFIED (TEST_PLAN C1).
- MTU 1280 = Surge default. dns-server inside [WireGuard] essential (general proxy
  policy). NO underlying-proxy on WG policy (loop). 10.64.0.1 not a leak; real issues:
  resolver/egress geo mismatch, fail-closed resolver, ipv6=false makes self-ip-v6 inert.
- NodeMaven grammar/ttl/SID correct; A9 was the only real bug there.
- Surge syntax verified against manual (SOURCES.md): [WireGuard] keys, socks5 udp-relay,
  block-quic, ip-version ignored under underlying proxy, dns-server system/IPs.

## Decisions (do not undo without saying so)
- Eviction: never automatic; explicit --yes + explicit target; prefer --reuse-device.
- Surge updates = merge inside managed-block markers; keep state.json field names.
- Probe: disruptive default kept + TCP-only mode; cookie (type 3) implemented.
- Responder stays pub (protocol-test counterparty), never wired into CLI.

## Outstanding debt
1. CHANGELOG.md: append per slice; final pass slice 13.
2. nodemaven::classify substring matching — known limitation, keep loose tests.
3. Stubs remaining: cli.rs, commands/mod.rs, main.rs, service.rs, state.rs, surge/mod.rs.
4. USER ACTION still outstanding: rotate NodeMaven password, delete/re-register Mullvad
   device (git history keeps leaked creds).
5. Untested labels to keep: hijack_dns acceptance, NodeMaven UDP ASSOCIATE, all macOS,
   live Mullvad response shapes, live relay list behaviour.

## NEXT ACTION
Slice 10: inspect legacy render_conf/write_conf + Test.conf + util/fs.rs, then implement
src/surge/mod.rs (render managed block + merge preserving unrelated bytes + atomic 0600
write) and tests/surge.rs (round-trip/idempotence/preservation/permission tests).
Then tests+clippy+fmt in one command, CHANGELOG entry, rewrite STATE.md, slice 11.
Last full suite: 138 green (Run 3, after slice 9).
