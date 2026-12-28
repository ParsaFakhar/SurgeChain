# TEST_PLAN — what the Linux sandbox cannot run

Run 23 Linux results (all green, crate 2.3.0, rustc 1.101.0):
`cargo build --release` OK; `cargo test --release` **288 passed / 0 failed**;
`cargo clippy --all-targets -- -D warnings` clean; `cargo fmt --check` clean.
The shim overflow test passes on a kernel with `tcp_wmem` max 4 MB (24 MB flood).
(Run 19: 247; run 21: 255; run 22: 274 → 278; run 23: 288.)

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
cargo test --release                  # expect 288 passed / 0 failed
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

## F. macOS DNS diagnostics (LAST_RUN's `am.i.mullvad.net` hypothesis)

The user suspects the macOS resolver. That is UNVERIFIED: the confirmed
NodeMaven API failure was a body-read timeout on the 753 KB relay list
(fixed run 16, RUNBOOK §10a), and the NodeMaven route resolves remotely
(`socks5h`), so macOS DNS cannot affect it. The DIRECT route and the `curl`
hints DO use the macOS resolver — that is where a DNS problem would show.
Run when `curl -sS -m 8 https://am.i.mullvad.net/json` fails:

```bash
scutil --dns                                   # which resolvers macOS asks, in order
dscacheutil -q host -a name api.mullvad.net    # does the name resolve at all?
dscacheutil -q host -a name am.i.mullvad.net
curl -sS -m 8 https://am.i.mullvad.net/json    # through whatever route is up
```

Interpretation:
- `scutil --dns` shows `10.64.0.1` as the only resolver while the Mullvad app
  is NOT "Connected" → the kill switch points DNS into a dead tunnel
  (RUNBOOK §11c/§11g). Connect the app first, or quit it entirely.
- `dscacheutil` returns no `ip_address:` line → system-resolver failure
  (the hypothesis holds for this name). It returns an IP but `curl` still
  times out → NOT DNS: blocking/routing instead.
- Stale cache suspected: `sudo dscacheutil -flushcache; sudo killall -HUP
  mDNSResponder`, then re-query.
- If tunnel DNS alone cannot bootstrap on the network, opt in:
  `surgechain setup --dns-fallback` (step G; trade-off in RUNBOOK §11g).

## G. `--dns-fallback` render + persistence (slice 28)

```bash
surgechain setup --dry-run --dns-fallback \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf
# expect: [General] dns-server = 10.64.0.1, system
#         [WireGuard mullvad] dns-server = 10.64.0.1   (tunnel-only, unchanged)
surgechain setup --dry-run --conf <same profile>
# expect: plain dns-server = 10.64.0.1 (default OFF), no state.json written

surgechain config init --dns-fallback      # remember it (0600 config.json)
surgechain config show                     # expect dns_fallback listed
surgechain setup --dry-run --conf <same profile>
# expect: bare setup STILL renders ", system" (apply_config OR-merge)
surgechain config init --no-dns-fallback   # forget it
surgechain setup --dry-run --conf <same profile>
# expect: back to plain 10.64.0.1
```

After a REAL `setup --dns-fallback` (registers a device), `surgechain rotate`
and `surgechain relay ...` must keep `, system` in `[General]` (it is
persisted in state.json) while `[WireGuard mullvad]` stays tunnel-only:
`surgechain show --conf-only | grep dns-server`.
Live in Surge: with the profile active, DNS must still resolve through the
tunnel; the `system` servers are queried concurrently (first valid answer
wins — on a poisoned network a fake NXDOMAIN can win, hence opt-in).

## H. Real Mullvad GUI-vs-daemon + relay-cache fallback (slices 26–27)

GUI detection against the real app (the Linux regression test uses fakes):

```bash
# with the Mullvad GUI open:
pgrep -x "Mullvad VPN"                     # expect a pid
surgechain doctor --network                # hints may reference the running app
# now QUIT from the menubar (not merely disconnect):
pgrep -x "Mullvad VPN"                     # expect: empty
pgrep -x mullvad-daemon                    # expect: still a pid (root daemon
                                           # survives by design, issue #4215)
surgechain doctor --network                # must NOT say "the Mullvad app is
                                           # running"; daemon-only hint instead
```

Relay cache (needs one earlier successful fetch, e.g. any working `setup`):

```bash
ls -l ~/.surgechain/relays.json            # exists, 0644, verbatim API JSON
surgechain setup --api-proxy http://127.0.0.1:9
# every API route dies in ms; expect a WARNING that the cached relay list is
# used (with its age) and setup proceeding to registration. If registration
# also fails, the original error still exits 1 and the service self-heal (A)
# still runs — the cache never hides a failure.
surgechain relay --mullvad-location 'Norway/Oslo' --api-proxy http://127.0.0.1:9
# expect: the same cache fallback in relay (new relay picked from the cache)
surgechain setup --relay-cache ~/.surgechain/relays.json --dry-run ...
# --relay-cache also works OUTSIDE --dry-run (setup only; relay uses the
# automatic <state-dir>/relays.json fallback)
```

## I. Deep probe on the Mac (slices 32–33, RUNBOOK §10e)

The connect-timeout failure (`tcp connect error: Operation timed out
(os error 60)`) and the poisoning hypothesis can only be separated on the
user's network. The Linux sandbox already proved the code paths: honest
answer → `Works`; `/etc/hosts` poisoning to 10.255.255.1 → `POISONED DNS`
with the trusted 45.83.223.193 probed OK (run 22).

```bash
surgechain doctor --network
```
Read, in order:
1. the resolver/DNS/TCP lines (§11c) — a total DNS blackout is the app's
   kill switch, not filtering;
2. the trusted DoH view line (NodeMaven first, then direct) and the
   system-vs-trusted comparison;
3. per-address lines: `TCP <ip>:443 …` then `HTTPS <ip> …` with the phase
   (connect / tls / headers / body) and timing — IPv4/IPv6 labeled;
4. the final `verdict:` line. Match it against the RUNBOOK §10e table:
   - `Works` → the network is not the problem; look at account/Surge;
   - `POISONED DNS` or `IP BLOCK` → use the NodeMaven route (setup retries
     it by itself) or `--api-proxy`;
   - `FILTERED AFTER CONNECT (phase: tls)` → SNI/DPI on the name.
5. Timing sanity: a blackholed IP must fail in ~10 s (the connect budget),
   NOT ~75 s (the old macOS SYN-retry ceiling).

Optional poisoning rehearsal on the Mac (restores afterwards!):

```bash
sudo cp /etc/hosts /etc/hosts.bak-surgechain
echo "10.255.255.1 api.mullvad.net" | sudo tee -a /etc/hosts
surgechain doctor --network           # expect POISONED DNS, trusted IP probed OK
sudo cp /etc/hosts.bak-surgechain /etc/hosts && sudo rm /etc/hosts.bak-surgechain
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
```

Also confirm the shim late-bind fix (slice 34): `surgechain service restart`
then `service status` — the ok line may say "took N.N s to bind"; a failure
now says "NOT listening after 5 s" instead of the old one-shot 700 ms check.

## J. Device-slot auto-evict on a real account (slice 36, RUNBOOK §11h)

Needs a real Mullvad account with all 5 slots used (`surgechain devices`
lists them). The fake-API tests pin the logic; only the live API proves the
DELETE/POST sequence end to end.

```bash
surgechain devices                    # 5 rows; note the newest NOT used here
surgechain show                       # state.json's device id = the protected one
surgechain setup --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf
# expect, in order: NodeMaven preflight ok → relay list → device slots 5/5 →
# WARNING "freeing the newest device not used here: '<name>' (<id>)" →
# DELETE that device → registered device '<new>' → profile written.
surgechain devices                    # still 5 rows; the protected id survives
```

Variants:
- `--no-auto-evict` on a full account → the old error lists the devices,
  nothing is deleted, exit 1;
- `--evict <id> --yes` → exactly that device goes, even if it is not the
  newest (explicit wins over auto);
- `--reuse-device <name>` → key rotated, no slot consumed, no DELETE;
- the state.json device is NEVER the auto-evict victim, even when it is the
  newest (keep is matched by id).

## Still unverified after this plan

- Real hostile-network behavior (ISP/DPI filtering) — only the user's network
  can prove it; the dead-proxy simulation covers the code path, not the filter.
- Throughput/latency under load (TCP head-of-line blocking is inherent to the
  design, RUNBOOK §10).
- macOS resolver behavior for `am.i.mullvad.net` (F) — the LAST_RUN hypothesis
  is unverified until these commands run on the Mac.
- Surge's concurrent-DNS semantics with `, system` live (G), the real
  Mullvad GUI/daemon discrimination (H), and the cache fallback on real
  launchd (H) — Linux tests cover the code paths with fakes only.
- Which filtering mechanism hits the user's Mac (I): the deep probe's
  verdict is the measurement; until it runs there, poisoning vs IP-block
  vs SNI-filter stays UNVERIFIED (the sandbox proved the code, not the
  network).
- The live DELETE/POST auto-evict sequence against the real Mullvad API (J)
  and the shim late-bind line on real launchd (I) — fake-API/fake-listener
  tests only here.