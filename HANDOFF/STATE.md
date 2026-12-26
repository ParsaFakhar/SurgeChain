# STATE — Run 15

Project: SurgeChain, Rust CLI (crate 2.3.0). Chain: app → Surge VIF →
NodeMaven SOCKS5 residential (UK/BT) → Mullvad WireGuard → udp2tcp shim →
relay TCP 443/80/5001. Repo github.com/ParsaFakhar/SurgeChain, branch `main`.

## Session-start audit (run 15, confirmed from git + checks)

- No `done:`/`untested:` commits exist; first `wip:` = 9ac6b13. Files changed
  since its parent (361a463): HANDOFF/* (notes), .gitignore (`/target`),
  tests/shim.rs (flood 40→400 × 60 KB = 24 MB). Nothing in src/ changed:
  slice 24 was "started" in afdf1d4's message only — the code is untouched.
- Fresh sandbox: rustup stable 1.101.0 + clippy + rustfmt installed from the
  network. Kernel tcp_wmem max = 4 MB — the same condition that broke the
  run-14 baseline, so the flood fix is testable here.
- Baseline BEFORE any code change this run: release build OK;
  `cargo test --release` 233 passed / 0 failed (the shim overflow test passes
  with the committed 24 MB flood); `cargo clippy --all-targets -- -D warnings`
  clean; `cargo fmt --check` clean. Slice 23 is therefore verified DONE.
- Slice-24 gaps re-confirmed in code: the Setup Err arm only calls
  setup_network_hint (src/commands/mod.rs:38-41); `relay` uses
  restart_if_installed (mod.rs:1030) → silent no-op when the agent was never
  installed. service::ensure (src/service.rs:429) is a no-op off macOS and
  without state.json; it installs when the plist is missing, bootstraps when
  not loaded, restarts when dead, and syncs a stale binary/plist.

## Slices

1–22. DONE per old notes (runs 1–13), code present and audited in run 14.
23. DONE — re-verified the squashed 2.3.0 tree this run: 233 tests, clippy,
    fmt all green; the 24 MB shim flood fix confirmed on a 4 MB tcp_wmem kernel.
24. DONE — (a) setup failure self-heal: service::ensure in the Command::Setup
    Err arm (src/commands/mod.rs); warn on its failure, original error kept;
    no-op without state.json / off macOS. (b) relay: restart_if_installed when
    the plist exists (the running shim must reconnect to the NEW relay),
    ensure when missing. Tests: tests/setup_failure.rs (2, macOS-safe: no
    state.json, or HOME removed so ensure fails at plist_path — cargo test
    never bootstraps a real LaunchAgent). Docs: CHANGELOG run-15 section,
    RUNBOOK §8 + §10a, HANDOFF/TEST_PLAN.md (macOS steps A/B).
    Checks on the final code: release build OK, 235 tests / 0 failed,
    clippy -D warnings clean, fmt --check clean.
25. DONE — HANDOFF/FINAL.md written (changelog, root causes, assumptions,
    open problems, sources, untested); SOURCES.md restored + extended;
    TEST_PLAN points at the historical plan; service.rs comment ref fixed.
    Per LAST_RUN.md: NO binary deliverable — the exact macOS
    pull/build/install/run commands (credential placeholders) are in the
    final chat reply. All checks green on the final tree: release build OK,
    235 tests / 0 failed, clippy -D warnings clean, fmt --check clean.

## NEXT ACTION

None — all slices DONE, project complete (run 15). If a new session starts:
read HANDOFF/FINAL.md and TEST_PLAN.md first; the open items are the user's
macOS verification (TEST_PLAN A–E) and the credential-history purge + password
rotation (FINAL.md "Problems found"). Do not re-do slices 23–25; the history
shows them done and checked.

## How to check (fresh sandbox)

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
. "$HOME/.cargo/env"
cd project
cargo build --release && cargo test --release && cargo clippy --all-targets -- -D warnings && cargo fmt --check
```
Run 15 result: all green BEFORE any code change (233 tests); after slice 24,
235 tests / 0 failed, clippy and fmt clean. macOS-only behavior (launchd,
lsof, Surge, real Mullvad/NodeMaven) cannot run here; exact steps are in
HANDOFF/TEST_PLAN.md.

## Notes

- LAST_RUN.md (user-written, never edited): "Don't give me a binary; I build
  on macOS. Finish with the exact commands to pull, build, install and run on
  my Mac." → slice 25 rewritten; overrides run-14's binary-deliverable plan.
- TASK.md stores the task verbatim except the Mullvad account and NodeMaven
  password (`<REDACTED>`). The real values are unknown to the agent; the final
  command uses placeholders the user replaces (they said they will).
- Security, still open: live credentials remain in git HISTORY (9014e7c and
  earlier) of this PUBLIC repo. Protocol forbids history rewrite; the user
  must rotate the NodeMaven password and purge history (git filter-repo/BFG).
- Demand → slice map: auto service install/reload on failure → 24; plain
  `surgechain` (no ~/bin path) → `install` (run 13, verified in code);
  credentials-embedded command → 25 (placeholders); "as few manual checks as
  possible" → verify/doctor self-heal (verified) + 24.
- Design note confirmed in code: setup cannot self-heal a filtered
  api.mullvad.net (registration needs the API). Recovery on the user's Mac is
  `verify` with the existing state.json; setup_network_hint already says "you
  do not need setup again". 24(a) adds the missing shim bring-up on failure.