# FINAL — SurgeChain 2.3.0, run 15 (2026-12-26)

Chain: app → Surge VIF → NodeMaven SOCKS5 residential (UK/BT) → Mullvad
WireGuard → local udp2tcp shim → relay TCP 443/80/5001. Rust CLI, macOS
target; Linux is the CI/sandbox platform.

## Changelog

Run 15 (this session):
- Slice 23 — re-verified the squashed 2.3.0 tree: baseline 233 tests green
  (the committed 24 MB shim-flood fix passes on a 4 MB `tcp_wmem` kernel),
  clippy `-D warnings` and rustfmt clean.
- Slice 24a — `setup`'s FAILURE path now calls `service::ensure`: with a
  previous `state.json` the shim is installed/bootstrapped/restarted even when
  the API is unreachable. A self-heal failure is a warning, never a replacement
  for the original error. No-op without state.json and off macOS.
- Slice 24b — `relay` installs the agent when the plist is missing (was a
  silent no-op via `restart_if_installed`); restarts it when installed, because
  the running shim must reconnect to the NEW relay.
- `tests/setup_failure.rs` (2 tests, macOS-safe: `cargo test` never bootstraps
  a real LaunchAgent). Suite now 235 tests / 0 failed; clippy/fmt clean;
  release build OK.
- Docs: CHANGELOG run-15 section, RUNBOOK §8 + §10a, HANDOFF/TEST_PLAN.md
  (macOS steps A–E), HANDOFF/SOURCES.md restored + extended.
- Per LAST_RUN.md: NO binary deliverable — the user builds on macOS; the exact
  pull/build/install/run commands are in the chat reply.

Earlier runs (detail in CHANGELOG.md): Rust port with security fixes (2.0.0);
saved config + NodeMaven auth fix (2.1.0); API reachability layers (2.1.1);
bridge wait/stop fixes (2.1.4); deployment self-check + `doctor --fix` (2.2.0);
`install` (PATH + agent repoint) and verify/setup success-path self-heal (2.3.0).

## Root causes of the field issues (2026-12-24 transcript)

1. "the command didn't automatically check for service status and do a reload
   or install": `setup` aborted on the filtered `api.mullvad.net` BEFORE its
   service step, leaving the shim `not loaded`; the user ran `service install`
   by hand. Run 13 healed the success paths; run 15 heals the failure path and
   `relay`. CONFIRMED in code + Linux tests; macOS proof is TEST_PLAN A/B.
2. "zsh: command not found: surgechain": `~/bin` was not on PATH. `install`
   (run 13) copies the binary, adds one marked PATH block, repoints the agent.
   CONFIRMED in code + tests/install.rs; on-Mac proof is TEST_PLAN C.
3. "service restart doesn't work / I rebuilt but nothing changed": launchd
   executes the DEPLOYED copy, not `target/release`; the `~/bin` copy was stale
   (2.2.0). `install`, `doctor --fix` and `ensure` sync the deployed binary/plist
   (runs 12–13). CONFIRMED in code; RUNBOOK §11e.
4. Run-14 baseline test failure: environment-sensitive, not a shim bug — Linux
   autotunes loopback TCP send buffers to `tcp_wmem[2]` (4 MB here), absorbing
   the old 2.4 MB flood. Fixed by flooding 24 MB. CONFIRMED (SOURCES.md).

## Assumptions (labelled per PROTOCOL)

- CONFIRMED: all code wiring above; 235 tests, clippy, fmt on Linux 1.101.0.
- PROBABLE: every launchctl interaction on real macOS (argv/plist are
  unit-tested, never executed against launchd here); the gateway accepting the
  folded e-mail login; the Mullvad-app coexistence diagnosis for RST/0-upload
  (measured only through the transcript).
- UNVERIFIED: real ISP/DPI filtering behavior, throughput, Surge activation on
  the user's Mac — TEST_PLAN A–E.

## Problems found, still open

- SECURITY (user action required): live credentials remain in git HISTORY
  (`9014e7c` and earlier) of this PUBLIC repo. The protocol forbids history
  rewrite, so the agent cannot purge them. Rotate the NodeMaven password (and
  treat the Mullvad account number as exposed), then purge with `git
  filter-repo`/BFG and force-push deliberately.
- Design limit: one TCP connection multiplexes every WireGuard datagram — TCP
  head-of-line blocking makes latency spikes under load inherent; protocol-level
  shaping cannot be beaten by flags (RUNBOOK §10b). Not a bug to patch.
- `setup` cannot self-heal a filtered API (device registration needs it). The
  recovery on the field Mac is `verify` with the existing state.json; the hint
  says "you do not need setup again", and the shim now comes up by itself.
- The Mullvad app must be QUIT (menubar, not just disconnected) before Surge
  activates the profile — two WireGuard clients cannot share the tunnel.

## Sources

HANDOFF/SOURCES.md (NodeMaven SDK, tcp(7)/tcp_wmem, rustup, launchctl,
field transcript + legacy Python).

## Everything still untested

HANDOFF/TEST_PLAN.md: A setup-failure self-heal on real launchd (incl. the
booted-out and first-run variants), B relay install/restart with a live API,
C install/PATH on the Mac, D the full suite on macOS, E live chain smoke
(verify/rotate/Surge/ipinfo) and the speed matrix. Real hostile-network
filtering and throughput are measurable only on the user's network.

## Deliverable

Per LAST_RUN.md: no binary. `main` builds clean on macOS; the exact
pull/build/install/run commands (with credential placeholders the user swaps)
are in the final chat reply.