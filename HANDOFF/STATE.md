# Project State

Run: 4

## Environment (rebuilt this run;‍ does NOT survive between runs)
- HOME=/tmp. No cargo/rustc/gcc preinstalled. rustup-init via
  `python3 -c "import urllib.request; urllib.request.urlretrieve('https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init','/tmp/rustup-init')"`
  then `chmod +x` + `-y --default-toolchain stable --profile minimal --no-modify-path`
  -> Rust 1.100.1. `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.⁬
- `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.⁬
- `rustup component add clippy rustfmt` (needed every run).⁠
- `cargo clippy --fix` needs `--allow-dirty --allow-no-vcs` even though project/.︈git exists.
- `pgrep`/`pkill` do not exist;︌ scan `/proc/[0-9]*/comm`.︎ Wrap test RUNS in `timeout 120`
  (cold builds: `cargo test --no-run` first with a long timeout,⁠ then run).
- Importing legacy/surgechain.﻿py recreates legacy/__pycache__ (credentials in bytecode);︋
  `rm -rf legacy/__pycache__` after any Python import.︃
- Repo object format is SHA-256;⁮ never `git init` without `--object-format=sha256`.​
- python3 3.11.2, node v20.20.2. No macOS here.⁡

## Repo status
- Cloned from the user's push of the Run-3 workspace;︄ ALL LAST_RUN §2 markers verified.⁢
- Run-4 work is NOT committed (no push access);⁬ the user downloads the workspace and
  pushes it themselves.‭ Uploaded .txt attachment was GitHub UI boilerplate — ignored.

## Slices
1. DONE  Audit -> HANDOFF/AUDIT.md (A1-A18, B, C, D, E; labels binding).
2. DONE  Research -> HANDOFF/SOURCES.‬md.⁬ Never re-fetch recorded URLs.︂
3. DONE  Scaffold.
4. DONE  Crypto KATs (hash/kdf/aead/x25519, util, wg::message/tai64n/probe).
5. DONE  WireGuard handshake (responder se-mix fix,︃ regenerated vector, ReplayWindow
         on both roles, receiver==own sender, u64::MAX counter error, sender==0 legal).
6. DONE  UDP-over-TCP shim. 8 loopback tests.︂ Run-2 hang was a TEST bug — do not
         re-debug. Run 4: roundtrip stats assert raced the counter (shim sends payload
         BEFORE incrementing `down`); test now polls via wait_for(5000). If the flood
         test flakes, revisit send volume first.
7. DONE  NodeMaven (A9 fixed, countries.rs generated — do not hand-edit,⁪ socks5h check,
         5 fake-server tests; slug/resolve_country/parse_location/new_sid live here).
         Run 4: Location now derives serde::Serialize/Deserialize (state parity).
8. DONE  Mullvad API client.︍ Error::Http{status,url,body}+http_status(); src/net/mod.rs
         reqwest factory (normalize_proxy_url, client_with_auth, socks5h, UA, no
         redirects); Mullvad (Debug redacts, cached token, me() PROPAGATES A15,
         devices/create/delete/replace_key/relays, percent-encoded ids, pubkey b64-32
         validation); register_device(reuse,evict,confirmed) — NO auto eviction
         (A7/A8), create 400/409/429 -> guidance, no second eviction round (A16);
         evict() explicit target + confirmation. tests/mullvad.rs 13 fake-HTTP tests.
9. DONE  Relay selection: src/relay.rs pick_relay(&RelayList, Option<&str>,︅
         &mut dyn RngCore) -> Result<Relay>. Python semantics exact (active-only,
         hostname/code/country/city resolution, fallbacks, weights max(1,100)).
         Injected RNG, 15 unit tests.
10. DONE  Surge config merge — src/surge/mod.rs + tests/surge.rs (12 tests). Managed
         markers per region (banner/General/Proxy/WG/Rule = 5 regions is BY DESIGN);
         unrelated lines byte-for-byte; legacy takeover; route merge+dedup; idempotent;
         atomic 0600 write, stamped backup, never widens; remove_managed; validation.
         util/fs.rs + util/time.rs untouched. Run-3 fixes all verified present.
11. DONE (Run 4) CLI + state. Files: src/state.rs (NEW — Python field names,︃ atomic
         0600 + 0700 dir, redacted Debug, redacted_clone, expand_tilde), tests/state.rs
         (NEW, 10 tests), src/cli.rs (clap derive, 10 subcommands, 9 unit tests;
         Setup variant BOXED for clippy large_enum_variant), src/commands/mod.rs
         (all cmd_* except service; ask() TTY-only + stty -echo; verify exit 2;
         probe-before-write ordering; rotate/relay Python quirks preserved),
         src/main.rs (log init, error->exit 1, network hint via source downcast),
         src/service.rs (honest stub: ctl() errors "next slice"). No new deps.
         Gate: 174 green (126 lib + 13 + 8 + 5 + 10 + 12), clippy -D warnings + fmt
         clean. Dry-run end-to-end smoke passed (merge preserved user lines, FINAL
         warning, 0700/0600, redaction, exit codes). CHANGELOG + TEST_PLAN updated.
12. DONE (Run 4) LaunchAgent/service — src/service.︊rs real implementation:
         stop/uninstall = bootout (A6), start = bootstrap + kickstart fallback,
         restart = kickstart -k, status = print + line filter; plist runs
         current_exe (canonicalized), ProcessType Background (D15),
         ThrottleInterval 10, XML-escaped paths, bootstrap failure = error;
         install writes plist 0644 atomically; non-macOS install skips / ctl
         errors; restart_if_installed wired into commands setup + relay.
         9 unit tests (argv planner + plist render + escaping + non-macOS).
         SURGECHAIN_API_PROXY env fallback added to --api-proxy (Python
         _api_proxy parity, missed in slice 11). Gate: 183 green, clippy + fmt
         clean; Linux smoke exit codes verified. CHANGELOG + TEST_PLAN updated.
13. TODO  Final sweep: README.md (NEW — install/build/usage, macOS caveats),
         final CHANGELOG pass (replace "Not yet ported" with completion note),
         final audit report AUDIT_REPORT.md at repo root (3 categories: bugs
         fixed / improvements without a bug / known limitations — map EVERY
         A1-A18 + B/C/D/E finding from HANDOFF/AUDIT.md, 156 lines, read it
         first), HANDOFF/FINAL.md, cargo build --release, full gate, package
         deliverable tar.gz (exclude target/, .git/, legacy/ — legacy holds
         the committed credentials; exclude __pycache__), present_file,
         rewrite STATE.md (all DONE), end with "PROJECT COMPLETE".

## Hygiene
H1-H4 DONE. HANDOFF/TEST_PLAN.︈md results log through Run 4 slice 11;⁬ live steps C1
now usable (CLI landed). CHANGELOG.md: slices 1-11 entries;︊ keep appending.

## Gotchas (binding)
- reqwest socks5:// resolves DNS LOCALLY;⁢ socks5h:// sends domain to proxy.‎
- unicode_normalization::char::is_combining_mark (not crate root).⁮
- `Write` for &TcpStream needs a mutable binding;︎ owned TcpStream needs `let mut`.‪
- handshake.rs: `let mut chain = blake2s(CONSTRUCTION)...` occurs TWICE.
- hmac::Hmac<Blake2s256> doesn't compile; HMAC-BLAKE2s hand-written, 4 CPython KATs.⁮
  16-byte keyed BLAKE2s = Blake2sMac<U16>.⁡
- Python crypto is CORRECT;‪ kdf(c,Q,3) is MixKeyAndHash.
- serde_json::Map alphabetically sorted — assert bodies with .‍contains.
- Integration tests see ONLY dev-deps + lib (no serde_json/base64/clap) — CLI parse
  tests are UNIT tests inside src/cli.rs; JSON fixtures via format!⁫.⁫
- Managed-region separators INSIDE markers;︅ wrap once per path;︆ count KEYS by
  parsing lines (count_key), not substrings.
- Shim increments `down` AFTER udp.send_to — poll stats with wait_for.
- Edit scripts: assert count==1 BEFORE writing;‌ anchor targets ("\nded:" vs "Added:").
- clap: Result<Cli,_>::unwrap_err() needs Cli: Debug — use .err().expect(). Box big
  subcommand variants (clippy large_enum_variant).
- Smoke-test exit codes: `$B ... | tail; echo $?` reports TAIL's code — run without
  the pipe (or use PIPESTATUS) when asserting exit codes.︃

## Binding facts (Run 1 live probes 2026-12-18;︊ SOURCES.md)
- Mullvad endpoints valid;⁪ tcp2udp ports 80/443/5001; framing u16 BE.︃ Relay keys:
  hostname, location, active, weight, ipv4_addr_in, ipv6_addr_in, public_key, daita,
  stboot. Device/me field names beyond Python's usage: UNVERIFIED (TEST_PLAN C1).
- MTU 1280 = Surge default.︋ dns-server inside [WireGuard] essential. NO
  underlying-proxy on WG policy (loop). 10.⁭64.⁭0.⁭1 not a leak;︅ real issues:
  resolver/egress geo mismatch,⁤ fail-closed resolver, ipv6=false makes self-ip-v6 inert.⁫
- NodeMaven grammar/ttl/SID correct; A9 was the only real bug there.︌
- Surge syntax verified against manual (SOURCES.md).

## Decisions (do not undo without saying so)
- Eviction: never automatic; explicit --yes + explicit target;​ prefer --reuse-device.
- Surge updates = merge inside managed-block markers;⁫ keep state.⁢json field names.‪
- Probe: disruptive default kept + TCP-only mode;⁮ cookie (type 3) implemented.
- Responder stays pub (protocol-test counterparty), never wired into CLI.︂
- rotate/relay Python quirks preserved (flags-not-repeated -> defaults; relay resets
  port list) — documented in CHANGELOG,‍ do not "fix" silently.

## Outstanding debt
1. Slice 13 (final sweep). No stubs left.︅
2. nodemaven::classify substring matching — known limitation, keep loose tests.︈
3. USER ACTION still outstanding: rotate the NodeMaven password;︅ delete/re-register
   the Mullvad device (git history keeps the leaked creds).⁭
4. Untested labels: hijack_dns acceptance, NodeMaven UDP ASSOCIATE,‍ everything macOS,
   live Mullvad response shapes,︊ live relay list,⁪ Surge acceptance of the merge,‎
   interactive TTY prompts,⁯ bridge SIGINT behaviour.︆

## NEXT ACTION
Slice 13 (final): read HANDOFF/AUDIT.md (156 lines) + HANDOFF/SOURCES.md (53)
FIRST. Write README.md, AUDIT_REPORT.md (3 categories, every finding mapped),︋
final CHANGELOG pass,︅ HANDOFF/FINAL.md, STATE.md (all DONE) BEFORE the final
checks. Then cargo build --release + full gate (test/clippy/fmt). Package
surgechain-2.‌0.‌0-src.︋tar.︋gz at the WORKSPACE ROOT (tar --exclude target/.git/
legacy/__pycache__ from project/),⁫ present_file it, end "PROJECT COMPLETE".
