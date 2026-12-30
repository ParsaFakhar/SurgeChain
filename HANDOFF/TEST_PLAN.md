# TEST_PLAN — what the Linux sandbox cannot run

Run 38 Linux results (all green, crate 2.3.0, rustc 1.101.0):
`cargo build --release` OK; `cargo test --release` **393 passed / 0 failed**;
`cargo clippy --all-targets -- -D warnings` clean; `cargo fmt --check` clean.
The shim overflow test passes on a kernel with `tcp_wmem` max 4 MB (24 MB flood).
(Run 19: 247; run 21: 255; run 22: 274 → 278; run 23: 288; run 24: 293;
run 25: 296; run 28: 306; run 30: 318 → 330; run 32: 341; run 35: 354;
run 36: 373 → 377; run 38: 379 → 380 → 391 → 393.)
The macOS-only install unit test that failed in the field
(`first_on_path_picks_the_earliest_executable_copy`, /private/var vs /var)
is fixed (slice 55) — expect the full suite green on macOS too.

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
surgechain verify                     # [1/4] handshake, [2/4] DNS, [3/4] NodeMaven GB/BT, [4/4] UDP relay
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

## K. Run 24–25 fixes on the Mac (PATH shadow, reserved-answer verdict, empty account)

The 2026-12-28 transcript's "still the same old issue" had TWO causes: an
older `surgechain` earlier on PATH ran pre-fix code, and the system resolver
answered api.mullvad.net with a private IP (10.10.34.36). Both are now
handled; these steps prove it on the Mac with the NEW binary.

```bash
# 1. Build and install so plain `surgechain` IS the new build (slice 38):
cargo build --release
./target/release/surgechain install
command -v surgechain            # must name the copy install just wrote
surgechain --version             # 2.3.0
which -a surgechain              # any OTHER copy listed first = still shadowed
# expect install to say "plain `surgechain` currently runs <old> (earlier on
# PATH); installing there so the shell picks up this build" when it overwrote
# a shadowing copy — or a loud rm/PATH warning when it could not.
surgechain doctor                # no "plain `surgechain` runs …" shadow note

# 2. The reserved-answer verdict (slice 39) on the REAL hijacked resolver:
surgechain doctor --network
# expect, when the resolver still answers 10.10.34.36:
#   DNS api.mullvad.net … !! RESERVED/PRIVATE — a hijacked answer
#   !! api.mullvad.net resolves to 10.10.34.36 — a private/reserved address …
#   this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS) …
#   verdict: POISONED DNS — … no trusted view is needed to see that
# timing sanity: the dead address fails in ~10 s (connect budget), NOT ~75 s.
grep -i mullvad /etc/hosts       # a hosts entry? remove it and flush:
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
# no hosts entry → the router/ISP resolver is poisoning; the NodeMaven route
# (socks5h, remote resolution) bypasses it — setup retries through it itself.

# 3. Empty account (LAST_RUN claim: 0 of 5 slots registered):
surgechain devices               # expect 0 rows (live API list, not state.json)
surgechain setup --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf
# expect: "Mullvad device slots: 0/5" → registered device '<new>' — NO reuse,
# NO eviction, nothing deleted. state.json's old device_id only protects
# against auto-evict; it never makes the code assume a device exists.

# 4. The live measurements the sandbox cannot do (current code, not the old
#    binary's transcript): does the 753 KB relay fetch through NodeMaven
#    succeed on that network, and does the verify handshake complete?
surgechain verify                # [1/4] handshake, [2/4] tunnel DNS, [3/4] NodeMaven, [4/4] UDP relay
tail -40 ~/.surgechain/bridge.log
# bridge.log refusals/timeouts to the relay's 443/80/5001 = relay TCP ports
# blocked on that network or the relay gone → `surgechain relay
# --mullvad-location 'Sweden/Gothenburg'` picks another (RUNBOOK §10b).
```

## L. Run 31–32 fixes on the Mac (routed NodeMaven check, Surge-first routes, profile recovery)

Prereq: the new build installed (step K.1), a working `state.json`, Surge
running with the surgechain profile ACTIVE (Enhanced Mode ON), the Mullvad
app QUIT (RUNBOOK §0).

```bash
# 1. The routed NodeMaven check (slice 45) — verify [3/4] through the chain:
surgechain verify
# expect:
#   [3/4] NodeMaven credentials (through Mullvad when Surge is up)
#   route: NodeMaven through Surge (127.0.0.1:6152) → Mullvad
#   ✓ NodeMaven reachable, exit IP … GB … BT
# The exit IP must still be the UK residential one (the check rides
# Mullvad → NodeMaven, exactly like the data plane).

# 2. Auth-final: a WRONG password must NOT be retried directly:
surgechain config init   # enter a deliberately wrong NodeMaven password
# expect: route: NodeMaven through Surge … then the auth refusal, and
# NO "retrying directly (bootstrap path)" line after an Auth result.
# Restore the right password afterwards (config init again).

# 3. Bootstrap labels: quit Surge (or deactivate the profile), then:
surgechain verify
# expect: "route: direct to NodeMaven (bootstrap path — no usable Surge
# listener)" and the [3/4] check still passing directly. Restart Surge.

# 4. Surge-first API routes (slice 45) with the chain up:
surgechain doctor --network
# expect routes: direct, "Surge 6152 (via Mullvad)", "NodeMaven via
# Mullvad" (the CONNECT forwarder), then the labeled direct NodeMaven
# bootstrap routes; the trusted DoH view says via "Surge (Mullvad)".
surgechain devices
# on a network where direct dies: "Surge's HTTP proxy answers on
# http://127.0.0.1:6152 - trying it (exits via Mullvad)" BEFORE any
# NodeMaven-direct retry.

# 5. Transport-fallback label: with Surge up but the profile's Mullvad
# leg BROKEN (e.g. stop the shim: surgechain service stop), verify:
# expect "through the tunnel: … — retrying directly (bootstrap path)"
# then the direct result. Restart the shim (service start) afterwards.

# 6. Profile-corruption recovery rehearsal (slice 42, the field bug):
cp ~/Library/Application\ Support/Surge/Profiles/Test.conf /tmp/Test.conf.safe
# delete ONE closing marker line ("# <<< surgechain managed block") in the
# profile with an editor, then:
surgechain relay
# expect: a loud warning that the managed block is corrupt, a backup of
# the corrupted file, a rebuild from the newest clean .bak-* backup,
# state.json + profile + shim all pointing at the SAME new relay, and a
# working chain afterwards (verify). Restore /tmp/Test.conf.safe if the
# rehearsal is not wanted on the live profile.
```

## M. Run 33–36 fixes on the Mac (leak guard, UDP relay [4/4], fingerprint expectations)

Prereq: the new build installed (step K.1), setup re-run with the NEW
binary so the leak-guard keys and the [Host] pin are rendered, Surge
ACTIVE with Enhanced Mode ON, the Mullvad app QUIT. For the UDP steps,
the NodeMaven dashboard toggle starts OFF (refusal path), then ON.

```bash
# 0. The leak-guard rendering (slice 50, RUNBOOK §12d):
surgechain setup --dry-run <the usual flags>
# expect the guard keys in [General] (udp-policy-not-supported-behaviour=
# REJECT, hijack-dns=*:53, encrypted-dns-server=https://8.8.8.8/dns-query,
# encrypted-dns-follow-outbound-mode=true, icmp-forwarding=false,
# ipv6-vif=auto), PROTOCOL,DOH,<NodeMaven> before FINAL, and the dry-run
# note that the [Host] pin is NOT resolved offline.
surgechain relay    # live re-render: [Host] gate.nodemaven.com = pinned IPs
grep -n 'gate.nodemaven.com' <the profile>   # the [Host] pin line

# 1. verify [4/4] with the dashboard UDP toggle OFF:
surgechain verify
# expect: [4/4] UDP relay … refused (rep 0x07) + the guidance naming
# dashboard.nodemaven.com → Residential & Mobile → Proxy Setup →
# Authentication → Residential card → Protocol SOCKS5 → "Enable UDP
# support". verify exits 2. The route line says "UDP ASSOCIATE through
# Surge (127.0.0.1:6152) → Mullvad; datagrams ride the VIF in Enhanced Mode".

# 2. Turn the dashboard toggle ON, wait a minute, then:
surgechain verify
# expect: [4/4] ✓ UDP relay works, exit IP <UK residential> …
#   ✓ UDP exit matches the TCP exit — WebRTC rides the same residential peer
# (or a DIFFERS line + ipinfo geo; sticky substitution stays in the SAME
# location, so a non-UK UDP exit FAILS verify — report it if seen).
# NoAnswer instead → Enhanced Mode ON? The datagrams must ride the VIF;
# NodeMaven's source-IP association behavior is UNVERIFIED until this runs.

# 3. DNS-leak sites in Chrome (chain up): dnsleaktest.com / bash.ws
# expect resolvers seen from the UK exit (DoH rides NodeMaven), NOT
# Norway (the 10.64.0.1 Mullvad egress) and NOT the real country. Browser
# Secure DNS left ON also rides NodeMaven (PROCESS-NAME rule). Anycast
# resolver geo is PROBABLE UK, not guaranteed — record what it shows.

# 4. WebRTC leak test (browserleaks.com/webrtc): srflx = the UK residential
# IP (the TCP exit or the substituted UK peer), NOT the real IP, NOT
# Norway. WebRTC stays fully ON — nothing disabled or hardened.

# 5. Opt-outs (slice 50/51):
surgechain setup --no-leak-guard <flags>   # guard keys + DOH rule + pin gone
surgechain verify --no-udp-check           # [4/4] skipped
# re-enable: setup without the flag (persisted; config init --leak-guard).

# 6. Fingerprint expectations (slice 52, RUNBOOK §13d): ips.al/tls
# TCP OS guess: Linux/Android (the residential exit peer — EXPECTED, not a
# bug, not a TLS verdict); TLS client guess: Chromium; HTTP/2 browser-like;
# RTT gap present (the chain). If the TLS guess is NOT Chromium → check
# Surge [MITM] hostnames and any TLS-intercepting antivirus first.
```

## N. Run 38 fixes on the Mac (macOS test fix, [4/4] stale pin, Thunderbird, full --proxy / HTTP mode)

Prereq: the new build installed (`cargo test --release` now passes the
install test that failed in the field — slice 55). Surge ACTIVE on
Test.conf, Enhanced Mode ON, Mullvad app QUIT.

```bash
# 0. The field's macOS unit-test failure is gone:
cargo test --release            # expect 393 passed / 0 failed (incl. install::tests)

# 1. "Mullvad didn't connect in Surge" (RUNBOOK §9): after setup, Surge must
#    run the profile itself. Reload Test.conf → set it active → Dashboard
#    'Mullvad' shows a live handshake. Then:
surgechain doctor --network     # expect "Surge's HTTP proxy answers on 127.0.0.1:6152"
surgechain verify               # [3/4]/[4/4] route "through Surge", not "bootstrap"
#    If the listener answers but the tunnel route failed, the fallback label
#    now says so (slice 55) instead of "no usable Surge listener".

# 2. [4/4] stale-pin fall-through (slice 55): with several [Host] pins, a pin
#    that accepts TCP but never answers SOCKS5 no longer fails the probe — it
#    falls through to a working pin. A genuine timeout reads "the gateway
#    accepted TCP but did not answer the SOCKS5 exchange in time", not the
#    misleading "no TCP answer" / os error 35.
surgechain verify               # [4/4] ✓ (UDP toggle ON) or the honest timeout

# 3. Thunderbird rides the residential exit (slice 56):
grep -n 'Thunderbird.app' <the profile>   # PROCESS-NAME,...,NodeMaven-GB,include-children
#    Thunderbird → About → troubleshooting / an IP-check mail header shows the
#    SAME UK residential IP as Chrome (both ride NodeMaven-GB).

# 4. Full --proxy input + sticky rotate (slice 57), HTTP for Multilogin:
surgechain setup --dry-run \
  --proxy 'gate.nodemaven.com:8080:<USER>-country-gb-zip-DH4-sid-<13chars>-speed-fast-norotate-true:<PASS>'
#    expect: NodeMaven-GB = http, gate.nodemaven.com, 8080 (no udp-relay on http),
#    NodeMaven-GB-UDP = socks5, ... 1080 udp-relay=true, PROTOCOL,STUN,NodeMaven-GB-UDP
#    before the process rules, username keeps -zip-DH4-...-norotate-true.
surgechain setup --proxy '<same>' --mullvad-account '<16 digits>' \
  --mullvad-location 'Norway/Oslo' --conf <profile> --install-service
surgechain rotate               # new sid; -zip-DH4- / -speed-fast- / -norotate-true KEPT
grep -n 'sid-' <the profile>    # the sid changed, the rest of the username did not
#    Multilogin: proxy type HTTP, gate.nodemaven.com:8080, same user/pass →
#    the profile's exit IP is the UK residential (same as the SOCKS5 path).

# 5. HTTP-mode WebRTC (slice 58): with the UDP toggle ON, browserleaks.com/webrtc
#    srflx = the UK residential IP (STUN rides the SOCKS5 sibling :1080).
surgechain verify               # [4/4] uses the SOCKS5 sibling port in HTTP mode
#    ips.al/tls: TCP OS Linux/Android (exit peer, §13e — no client library fixes
#    it), TLS Chromium. The HTTP/SOCKS5 same-exit fact is user-confirmed.
```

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
- Run 24–25 (K): the install PATH-shadow override on the user's real PATH
  layout; the reserved-answer verdict against the user's REAL hijacked
  resolver (the sandbox rehearsal used /etc/hosts, not a poisoning ISP);
  the empty-account registration against the live API; the current code's
  NodeMaven relay fetch and verify handshake on that network (the
  transcript's timeouts were the OLD binary's).
- Run 31–32 (L): the routed NodeMaven check through the REAL Surge listener
  and Mullvad leg (the sandbox used a fake CONNECT proxy + fake SOCKS5
  gateway on 6152); Auth-final and the transport-fallback/bootstrap labels
  on live failures; the Surge-first API/DoH routes against the real
  filtering; the corrupt-profile rebuild from a real Surge-mangled file
  (the sandbox rehearsal synthesized the corruption).
- Run 33–36 (M): the live DoH egress geo through the UK exit (anycast
  resolver geo is PROBABLE UK, not guaranteed); the real WebRTC srflx
  through NodeMaven's residential UDP (the dashboard toggle and the
  gateway's source-IP association check are UNVERIFIED — the sandbox used
  a fake gateway + fake UDP relay); NodeMaven's actual BND.ADDR behavior
  (0.0.0.0 vs a concrete address — the re-pin path is unit/integration-
  tested, not live); the TXT whoami path through the real residential UDP
  peer (the wire format was confirmed from the sandbox, the chain path is
  not); sticky substitution mid-session; the ips.al/tls readings on the
  user's Mac (§13d expectations).
- The §12 Surge settings checklist values on the user's Surge version
  (vif-lockdown is 6.13+ beta; the DNS-section defaults were read from the
  official manual, not measured on his Mac).- Run 38 (step N): the macOS install-test fix and the [4/4] stale-pin
  fall-through are unit/integration-tested on Linux (incl. a 127.0.0.2
  blackhole pin), not on the user's Mac; Thunderbird's real egress IP
  matching Chrome's; the full --proxy sticky rotate keeping zip/speed/
  norotate live; Multilogin over HTTP 8080 reaching the UK exit; HTTP-mode
  WebRTC STUN riding the SOCKS5 sibling :1080 (the sibling rendering + the
  [4/4] sibling-port routing are tested offline, the live chain is not);
  the "Mullvad didn't connect in Surge" diagnosis (profile-not-active is
  PROBABLE from the transcripts, not reproduced here).
