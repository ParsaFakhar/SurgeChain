# LAST_RUN.md — Run 3 cut off by usage limit (not a crash)

## 0. Read this first
- STATE.md is accurate for slices 1–9 but STALE for slice 10: it was written at the
  "inspection" stage, before the code existed. True status is §2. Same failure mode
  as Runs 1–2.
- Nothing in Run 3 was committed by the agent (no push access). The pushed branch was
  `2fffa5d "run 2"`. I downloaded the Run-3 workspace and pushed it myself. Verify the
  §2 markers against the real tree before trusting either document. If the Run-3 files
  are absent, the workspace was not pushed — say so in one line and stop, do not rebuild.
- The last file diff I actually saw was `append_managed` in src/surge/mod.rs (separator
  moved inside the markers). Two edits ran AFTER that diff: a script edit that printed
  "fixed double wrapping" (should have landed — verify, §3c), and a script edit to
  tests/surge.rs that FAILED its assert BEFORE writing — tests/surge.rs was NOT modified
  by it (§4).
- Remote repo is SHA-256. Never `git init` without `--object-format=sha256`.

## 1. Environment — rebuilt every run, does not survive
- HOME=/tmp. No cargo/rustc/gcc preinstalled. rustup-init via python3 urllib from
  https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init, then
  `-y --default-toolchain stable --profile minimal --no-modify-path` -> Rust 1.100.1.
  `export PATH="$HOME/.cargo/bin:$PATH"` in EVERY shell call.
- `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.
- `rustup component add clippy rustfmt` (every run).
- `cargo clippy --fix` needs `--allow-dirty --allow-no-vcs`.
- No pgrep/pkill; scan /proc/[0-9]*/comm. Cold builds: `cargo test --no-run` with a long
  timeout first, then wrap test RUNS in `timeout 120`.
- `rm -rf legacy/__pycache__` after any Python import (credentials in bytecode).
- python3 3.11.2, node v20.20.2. No macOS here.

## 2. True status — do NOT redo
Slices 1–9 DONE. Slice 10 code COMPLETE; ONE known TEST bug remains (§4). 11–13 TODO.
Last gate: 117 lib + 13 mullvad + 8 shim + 5 socks5 green; surge 11 pass / 1 fail;
clippy -D warnings clean; fmt clean. After the §4 fix expect 155 total green.

- Slice 7 lint debt cleared (unused TcpStream import auto-removed in tests/socks5.rs).
- Slice 8 DONE — STATE.md's slice-8 entry is accurate. Files: src/error.rs (Error::Http
  + http_status()), src/net/mod.rs (NEW), src/mullvad/mod.rs (NEW), src/nodemaven/mod.rs
  (check_with_target -> net::client_with_auth), tests/mullvad.rs (NEW, 13 tests).
  Suite was 123 green x2 at slice end.
- Slice 9 DONE — src/relay.rs (NEW, pick_relay + 15 unit tests). Suite 138 green.
- CHANGELOG.md EXISTS (slices 1–9 entries). TEST_PLAN.md has the results log + live steps.
- Slice 10 — src/surge/mod.rs (NEW, ~600 lines) + tests/surge.rs (NEW, 12 tests).
  util/fs.rs and util/time.rs already had atomic-0600 write / backup / stamp helpers;
  they were NOT modified — do not edit them. No new deps; Cargo.toml unchanged.
- examples/dbg.rs was a throwaway debug aid, deleted (`rm -rf examples`). If examples/
  exists in the tree, delete it.

Markers (all must hit if my push worked):
- src/net/mod.rs: `normalize_proxy_url`, `client_with_auth`
- src/mullvad/mod.rs: `register_device`, `fn evict`, manual Debug with `<redacted>`
- src/relay.rs: `pick_relay`, `weighted_index`
- src/surge/mod.rs: `append_managed`, `insert_or_append`, `MARKER_OPEN`
- tests/mullvad.rs: 13 `#[test]`; tests/surge.rs: 12 `#[test]`
- CHANGELOG.md exists; STATE.md says "Run: 3"; tests/socks5.rs has no TcpStream import.

## 3. surge/mod.rs — verify three fixes; repair only what is missing
All three were applied in Run 3, but I only SAW the diff for (b). Check each:

(a) `general_has_key` helper exists; merge_profile uses
    `let has_user_routes = general_has_key(&lines, "tun-excluded-routes");`

(b) append_managed is EXACTLY (this is the change I confirmed receiving):
    fn append_managed(lines: &mut Vec<String>, body: Vec<String>) {
        ensure_trailing_newline(lines);
        let mut region = vec![format!("{MARKER_OPEN}\n")];
        if !lines.is_empty() {
            // Inside the markers: stripping the region removes the separator too.
            region.push("\n".to_string());
        }
        region.extend(body);
        region.push(format!("{MARKER_CLOSE}\n"));
        lines.extend(region);
    }
    WRONG variant: blank pushed BEFORE `region.extend(wrapped(body))` -> one extra
    blank line accumulates before the appended [WireGuard mullvad] on every merge.

(c) DOUBLE-WRAP FIX — grep for `wrapped(body.to_vec())` inside insert_or_append.
    Correct: insert_or_append takes an UNwrapped body; existing section ->
    `let block = wrapped(body.to_vec());` inserted at section end; missing section ->
    content = [format!("[{name}]\n")] + body, then append_managed(lines, content).
    merge_profile call sites pass `&general_block(p, !has_user_routes)`, `&proxy_block(p)`,
    `&rule_block(p)` — NO outer `&wrapped(...)`. WG: `append_managed(&mut lines,
    wireguard_section(p))`.
    WRONG variant: call sites pass `&wrapped(...)` AND append_managed wraps again ->
    nested `# >>>` markers -> orphan `# <<<` lines accumulate per merge.

Symptom map (do not re-derive): extra blank line per merge = (b) missing; nested/open
markers or orphan `# <<<` after the banner = (c) missing. Ground truth with all three:
render_full = 48 lines and merge(full) == full byte-identical. After any repair run
`cargo clippy --fix --allow-dirty --allow-no-vcs` (Run 3 also landed two
trim_split_whitespace auto-fixes in this file) then `cargo fmt`.

## 4. The ONE remaining failure — TEST bug, the merger is CORRECT
tests/surge.rs::legacy_python_template_is_taken_over_without_duplicates fails:
`assert_eq!(count(&out, "tun-excluded-routes"), 1, "route line duplicated")` -> left 2.
CONFIRMED cause: count() counts raw substrings; legacy/Test.conf contains the COMMENT
"# (tun-excluded-routes only affects the VIF; ..." which mentions the key. The merged
profile has exactly one real key line. Fix the TEST, not the code:
1. Add after fn count():
    fn count_key(hay: &str, key: &str) -> usize {
        hay.lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with('#')
                    && t.split_once('=').map(|(k, _)| k.trim() == key).unwrap_or(false)
            })
            .count()
    }
2. Switch TWO call sites to count_key: the legacy-test assert (the one with the
   "route line duplicated" message) and the bare
   `assert_eq!(count(&out, "tun-excluded-routes"), 1);` in
   user_tun_excluded_routes_are_merged_not_replaced.
GOTCHA that killed the Run-3 attempt: the edit script targeted that bare assert WITH
`// Re-merge must not append the route twice.` on the SAME line. In the real file the
comment is on the FOLLOWING line. The assert (count=0) fired BEFORE the temp-file
write, so NOTHING from that script landed — count_key does NOT exist yet. Grep the
real lines first and target the bare assert without any comment.
Also: the heredoc failed but the gate commands after it were newline-separated (not
&&-chained), so they ran anyway; the traceback at the end of the Run-3 log is the edit
failing, not the tests. Expected after the fix: 117+13+8+5+12 = 155 green.

## 5. Slice-10 handoff docs still owed (write right after the gate passes)
- CHANGELOG.md slice-10 entry: A1 fixed (managed-block merge, unrelated lines
  byte-for-byte, legacy marker-less takeover without duplicates, tun-excluded-routes
  MERGED into the user's line with dedup, idempotent merge, deterministic banner with
  no timestamp); A2 fixed (atomic write, mode preserved but never wider than 0600,
  stamped backup keeps the original mode); remove_managed strips markers + legacy
  artifacts + the relay /32 from the user's route line; validation added (relay IPv4
  parse, non-zero ports, non-empty proxy name). Known limitations, state honestly:
  old relay /32s accumulate in the user's route line across rotations (harmless
  Mullvad IPs); a user FINAL rule shadows managed FINAL,Mullvad (warned, never
  reordered); taken-over dns-server/ipv6 are NOT restored by remove_managed (backup
  holds originals); legacy banner comments and old-relay IP-CIDR DIRECT rules remain.
- TEST_PLAN.md: slice-10 results (preservation, idempotence, legacy takeover, route
  merge, rotation, FINAL ordering, remove, permissions/backup, dry-run, CRLF, missing
  sections) + NOT proven: Surge actually loading the merged profile (Mac step B2).
- Rewrite STATE.md whole: Run 4, slice 10 DONE, slice 11 next.

## 6. Binding facts / decisions / gotchas
Unchanged from Run 2 §5–6 and STATE.md: socks5h everywhere; Mullvad endpoints valid;
MTU 1280; dns-server inside [WireGuard] essential; no underlying-proxy on the WG
policy; eviction explicit --yes + explicit target only; Surge merge inside markers;
keep state.json field names; probe disruptive default + TCP-only mode; Responder pub,
test-only; Python crypto correct; HMAC-BLAKE2s hand-written, KAT-pinned. New this run:
- serde_json Map sorts keys alphabetically (no preserve_order) — assert with .contains,
  never exact multi-key JSON strings.
- Integration tests see only dev-deps + the lib (serde_json/base64 are NOT dev-deps —
  build fixtures with format!, verify keys via Keypair round-trips).
- Owned TcpStream needs `let mut` for .read(); &TcpStream Write needs a mut binding.
- Managed-region separators must live INSIDE the markers; wrap exactly once per
  insertion path (§3). Count config KEYS by parsing lines, not substrings (§4).

## 7. Outstanding debt
1. §4 fix + §5 docs; then slices 11 (CLI+state), 12 (service), 13 (final sweep).
2. Stubs remaining: cli.rs, commands/mod.rs, main.rs (println), service.rs, state.rs.
3. nodemaven::classify substring matching — known limitation, keep loose tests.
4. USER ACTION still outstanding: rotate the NodeMaven password; delete/re-register the
   Mullvad device (git history keeps the leaked creds).
5. Untested labels to keep: hijack_dns acceptance, NodeMaven UDP ASSOCIATE, everything
   macOS, live Mullvad response shapes, live relay list, Surge acceptance of the merge.

## 8. NEXT ACTION
Verify §2 markers -> rebuild env (§1) -> check/repair §3 (a)(b)(c) -> apply §4 -> ONE
gate: cargo test (expect 155 green) + clippy --all-targets -- -D warnings + fmt --check
-> write §5 docs -> STATE.md Run 4, slice 10 DONE -> slice 11: read legacy
load_state/save_state/_creds/argparse first; keep state.json field names; atomic 0600;
clap CLI for setup rotate relay verify devices locations service bridge (+ evict:
explicit target + --yes, no implicit newest). Do not redo slices 1–9. Do not re-debug
the surge merge — the only real bugs were §3(b) and §3(c), both diagnosed.