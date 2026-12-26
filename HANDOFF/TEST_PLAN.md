# TEST_PLAN — what the Linux sandbox cannot run

Run 15 Linux results (all green, crate 2.3.0, rustc 1.101.0):
`cargo build --release` OK; `cargo test --release` **235 passed / 0 failed**;
`cargo clippy --all-targets -- -D warnings` clean; `cargo fmt --check` clean.
The shim overflow test passes on a kernel with `tcp_wmem` max 4 MB (24 MB flood).

Everything below needs macOS (launchd, lsof, Surge) or live credentials.
Run them in order on the Mac; each step says what to expect. The historical
per-run plans (runs 7–13: doctor --fix, dry-run inertness, config, network
routes, speed matrix) are recoverable with
`git show 9014e7c:HANDOFF/TEST_PLAN.md`; their still-relevant steps are
folded into C/E below and RUNBOOK §9–§11.

## A. Setup-failure self-heal (slice 24a) — the exact field scenario

Prereq: `~/.surgechain/state.json` from an earlier successful setup (present on
the field Mac). A dead `--api-proxy` simulates the filtered `api.mullvad.net`
without needing a hostile network: every API route fails in milliseconds.

```bash
surgechain service uninstall          # bootout + remove the plist
surgechain service status             # expect: not loaded
surgechain setup --api-proxy http://127.0.0.1:9
```
Expect, in order:
1. the API error (the setup still FAILS, exit 1 — the error is not hidden);
2. before it, `service: no LaunchAgent yet - installing one` and a listening
   shim line — the manual `service install` from the 2026-12-24 transcript is
   now automatic;
3. `surgechain service status` → active with a pid;
4. `surgechain verify` → handshake + DNS + NodeMaven ok (quit the Mullvad app
   first, RUNBOOK §0).

Variants:
- plist present but job booted out (`launchctl bootout gui/$(id -u)
  ~/Library/LaunchAgents/net.surgechain.udp2tcp.plist`, keep the file):
  expect `service: the agent is not loaded - bootstrapping it`.
- first-run guard: `surgechain setup --state-dir /tmp/empty-state
  --api-proxy http://127.0.0.1:9` → must fail WITHOUT creating
  `/tmp/empty-state/state.json` or any LaunchAgent (ensure is a no-op without
  state). Covered cross-platform by tests/setup_failure.rs.

## B. Relay self-heal (slice 24b)

Needs a working API path (on the filtered network:
`export SURGECHAIN_API_PROXY='socks5h://<nm-user>:<nm-pass>@gate.nodemaven.com:1080'`
or Surge's `http://127.0.0.1:6152`).

```bash
# 1. agent installed and running:
surgechain relay --mullvad-location 'Sweden/Gothenburg'
surgechain service status             # expect: NEW pid (restarted, not reused)
surgechain verify                     # handshake ok against the new relay

# 2. agent never installed:
surgechain service uninstall
surgechain relay --mullvad-location 'Norway/Oslo'
# expect: "service: no LaunchAgent yet - installing one", shim listening,
# verify ok — previously this was a silent no-op.
```

## C. install / PATH (run 13 wiring, re-verify on the Mac)

```bash
cargo build --release
./target/release/surgechain install   # copy + PATH block + agent repoint
# open a NEW terminal (or: source ~/.zshrc)
surgechain --version                  # expect: surgechain 2.3.0, no ~/bin prefix
surgechain doctor                     # "the agent runs this exact binary (2.3.0)"
surgechain install                    # second run: "already installed", no new PATH line
```

## D. Test suite on macOS

```bash
cargo test --release                  # expect 235 passed / 0 failed
cargo test --release --test shim      # includes the 24 MB overflow flood
```
tests/setup_failure.rs is macOS-safe: it never bootstraps a real LaunchAgent
(no state.json, or HOME removed so ensure fails at plist_path). Its macOS-only
assertion checks the self-heal warning appears when ensure cannot run.

## E. Full chain smoke (live credentials, Surge running)

```bash
surgechain verify                     # [1/3] handshake, DNS, [3/3] NodeMaven GB/BT
surgechain rotate                     # new residential exit IP
```
Activate the profile in Surge, quit the Mullvad app, then browse
https://ipinfo.io in Chrome → expect a UK/BT residential IP (the PROCESS-NAME
rule), not the Mullvad exit. `tail -40 ~/.surgechain/bridge.log` shows dials
and reconnects.

## Still unverified after this plan

- Real hostile-network behavior (ISP/DPI filtering) — only the user's network
  can prove it; the dead-proxy simulation covers the code path, not the filter.
- Throughput/latency under load (TCP head-of-line blocking is inherent to the
  design, RUNBOOK §10).