# SurgeChain runbook — macOS, from a cold machine to a working chain

This is the order that works.︋ Everything here runs **as your own user**;︎ `sudo`
is never needed and actively breaks the install (see §7).

The chain it builds:

```
Chrome ──▶ [Surge VIF] ──▶ NodeMaven SOCKS5 (UK residential)
                              │  underlying-proxy
                              ▼
                        Mullvad WireGuard ──▶ udp2tcp shim ──▶ TCP 443 ──▶ Mullvad relay
```

Chrome's traffic leaves through NodeMaven's UK residential IP;⁤ NodeMaven's own
connection leaves through Mullvad;︂ only the shim's TCP connection to the relay
goes out over your real ISP address.︊

---

## The five phases, with a checkpoint after each

Run them in order. Each phase ends in something you can see; if a checkpoint
fails, stop there - the next phase cannot fix it and its symptom will look like
a network fault.

| # | Phase | Command | Checkpoint (what must appear) |
|---|---|---|---|
| 1 | Build + install | `cargo build --release` then `./target/release/surgechain install` | `copied to ...`, `PATH: added ... to .../.zshrc`; after `source ~/.zshrc`, plain `surgechain --version` works |
| 2 | Preview (writes nothing) | `surgechain setup --dry-run ...` (§3) | the profile sample on stdout; no state dir, no profile change |
| 3 | Real setup | `surgechain setup ... --install-service` (§4) | `registered device '...' -> 10.x.x.x/32`, the relay line, profile written, **and** `shim: udp/51820 listening (surgechain pid N)` |
| 4 | Prove the transport | `surgechain service status` then `surgechain verify` | `state = running` and the same pid in both lines; `WireGuard handshake over TCP 443`, `data plane: DNS through the tunnel answered ...` |
| 5 | Surge + Chrome | reload `Test.conf` then activate, then `https://ipinfo.io` | UK, ISP line shows BT; then the §8 throughput/relay checks if you want them |

**After any `cargo build --release`, phase 1 is the only step you need.** It is
idempotent and never touches `state.json`, the keys or the profile.

```bash
cargo build --release && ./target/release/surgechain install
```

Why that is not paranoia: launchd runs the *path recorded in the plist*, so a
`cargo build` on its own changes nothing it will ever execute. `install` copies
the new build over that path, repoints the plist if it moved, restarts the job
and prints whether udp/51820 is bound; `surgechain doctor` proves it
byte-for-byte (BLAKE2s).

**Always run the NEW binary to deploy.** A `~/bin/surgechain` left over from an
older run cannot know flags that were added after it was built - that is how
`doctor --fix --from` answered `error: unexpected argument '--from'` on a 2.1.4
copy. `./target/release/surgechain ...` is always the build you just made.

---

## 0. Preconditions (check these first — most failures are one of them)

| # | Requirement | How to check |
|---|---|---|
| 1 | **The Mullvad app is QUIT**, not merely disconnected | menu bar → Mullvad → Quit. Also disable *Launch at login*. |
| 2 | Surge Mac 6.x with its helper installed | Surge → Settings → check "Enhanced Mode"/helper is enabled |
| 3 | `surgechain` built from **this repo's Rust code** | `cargo build --release` |
| 4 | Mullvad **account number** (16 digits) — *not* a WireGuard key | mullvad.net → Account |
| 5 | NodeMaven **Proxy Username + Proxy Password** | dashboard → Proxy Setup (a pair *separate* from your login) |
| 6 | The binary lives at a path you will keep | copy it to `~/bin/surgechain` (see §2) |
| 7 | `api.mullvad.net` is reachable, **or** NodeMaven is | `curl -sS https://api.mullvad.net/app/v1/relays -o /dev/null` — if it hangs, read §10 |

### The Python script is not this program

`Downloads/SurgeChain/surgechain.py` is the 1.‎0.‎0 prototype.︋ It is not
maintained and doesn't contain any of the fixes below (login folding, the
credential preflight, the inert `--dry-run`,︃ the root guard,‍ `doctor`).‍ Its
binary name is also why `python3 surgechain.py verify` failed from `~` in the
field transcript. Everything here is the Rust `surgechain` binary.

### Why the Mullvad app must be quit

Two WireGuard clients on one Mac fight over the same thing: the default route.︆
The Mullvad app installs its own `utun` and `0/1` + `128/1` routes and, when it
is disconnected, its **kill switch (pf)** can drop traffic it did not create —
including this tool's TCP connection to the relay.‌ The symptoms are exactly the
ones in the field report: an occasional `connection reset`,‭ a tunnel that
handshakes but moves ~0.⁡5 Mbit/s, and an upload test that reports **0 B**.﻿

You can keep the app installed and keep your own account logged in;⁢ it just has
to be **not running** whilst this chain is up.︇ Surge's VIF is the only tunnel.⁡

### NodeMaven credentials are a pair of their own

Dashboard → *Proxy Setup* shows **Proxy Username** and **Proxy Password**.⁯ They
aren't your account e-mail and not your account password.‬ The user name is the
address with `@` and `.` replaced by `_`:

```
parsafakhar2@gmail.com      →  parsafakhar2_gmail_com
```

Paste either form;⁣ the CLI folds an email automatically and prints what it utilized
(`NodeMaven username: …`).︇ If that line doesn't start with your dashboard
username, stop here — the gateway will answer `0x01`.⁮

---

## 1. Clean up any previous attempt

```bash
surgechain doctor            # read-only: lists root-owned / stale artifacts
surgechain doctor --fix      # removes what a user may remove
```

Exit code `2` means "findings, nothing changed"; `1` means "something still
needs sudo" and prints the exact commands (usually `sudo rm -rf
~/.surgechain`).‬ Fix those, then run `surgechain doctor` again until it says
`no root-owned or stale artifacts found`.︊

Do this **before** `setup`: a root-owned `~/.surgechain/state.json` cannot be
overwritten by your user,⁬ and the failure looks like a random permissions bug.︇

---

## 2. Put the binary somewhere stable,⁤ then build

The LaunchAgent records the absolute path of the binary that installed it
(`current_exe`).⁣ If you run `./target/release/surgechain` and later
`cargo clean`,︋ the agent points at a file that no longer exists — `doctor`
reports this as `runs '…', which no longer exists`.‬

```bash
cargo build --release
mkdir -p ~/bin && cp target/release/surgechain ~/bin/
~/bin/surgechain --version
```

Then let the binary place itself, once:

```bash
./target/release/surgechain install
```

It picks the directory the LaunchAgent already uses (so a working install is not
churned), else a writable directory already on `PATH` (`/usr/local/bin`,
`~/.local/bin`), else `~/bin`; adds a marked `export PATH="...:$PATH"` block to
`~/.zshrc` (or `~/.bash_profile`) with a timestamped backup when it has to;
repoints the LaunchAgent at the copy and makes sure the shim is serving. It
prints `source ~/.zshrc`, after which plain `surgechain ...` works everywhere.

`--dir <path>` places it elsewhere, `--no-path` skips the rc edit, `--no-service`
leaves the agent alone, `--dry-run` prints the plan. Re-running it writes
nothing.

`surgechain doctor --fix` remains the checker for a deployment that drifted;
`--from` defaults to the binary you are running, so `doctor --fix` alone repairs
a plist that moved, and `doctor --fix --from <new build>` copies a specific one.​

---

## 3. Preview the profile (writes nothing)

```bash
~/bin/surgechain setup --dry-run \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf
```

Prints the profile it *would* write,‬ with placeholder keys.‭ No state directory,‎
no LaunchAgent, no probe, no file change,‍ **no network**: it does not contact
`api.mullvad.net` (it renders a placeholder relay instead of `--relay-cache`),⁪
and it neither asks for nor prints credentials.︊ That matters on a network that
filters Mullvad, where the real setup can't even list relays.⁢

Read two lines before going on:

* `NodeMaven username: …` — must match your dashboard username.︅
* `relay: no-osl-wg-103 (…) · Norway/Oslo` — the Mullvad exit.⁪

---

## 4. Real setup

**Surge should not be running this profile yet.‌** Either quit Surge,︎ or switch
to a different profile.︄ The setup probe uses the profile's own WireGuard key
directly against the local shim;︊ if Surge is already running that key,‍ the probe
takes over the session for a moment and Surge has to re-handshake.︈ Harmless, but
confusing when you are watching the dashboard.⁭

```bash
~/bin/surgechain setup \
  --mullvad-account '<16 digits>' \
  --nm-user '<proxy username or account e-mail>' \
  --nm-pass '<proxy password>' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service
```

What it does,‎ in order — each step can fail on its own and says so:

1. `checking NodeMaven credentials` — a real SOCKS5 login **before** anything is
   registered. On `0x01` it stops here: no device, no profile. `--no-proxy-check`
   skips it.
2. `Mullvad: registering a dedicated WireGuard device` — one of your 5 slots.︍
3. `installing the UDP-over-TCP shim` — LaunchAgent
   `~/Library/LaunchAgents/net.surgechain.udp2tcp.plist`.︆
4. `verifying (before the profile is written)` — handshake + DNS through the
   tunnel.
5. writes the profile (merging into an existing one,‎ with a `.bak`).⁫

Expected success:

```
✓ auth ok, exit 84.x.x.x - GB … BT
✓ WireGuard handshake over TCP 443 (… ms)
✓ data plane: DNS through the tunnel answered …
▸ wrote …/Test.conf
```

---

## 5. Bring Surge up

1. Surge → **Profile** → select the profile you wrote (Surge reloads it).︋
2. Surge → **Dashboard** → the `Mullvad` policy should show a live handshake.︃
3. Chrome → <https://ipinfo.io> → **UK**, residential ISP (BT), not Mullvad.

That's the whole chain.︇ If ipinfo shows Norway,︋ Chrome is not matching the
`PROCESS-NAME` rule and is going out through Mullvad only.︉ If it shows your
home ISP, Surge is not in VIF mode.⁣

---

## 6. Reading Surge's configuration test (it will show ❌ that do not matter)

With `FINAL,Mullvad`,⁠ **every** packet goes into the tunnel — including the ones
Surge's own check uses.⁠ So:

| Check | Expected | Meaning |
|---|---|---|
| ❌ Ping default router timeout | normal | ICMP goes into the tunnel |
| ❌ DNS timeout `10.64.0.1:53` | normal* | Mullvad's in-tunnel resolver, queried through the tunnel |
| ⚠️ Direct connection failed | normal | there is no direct path by design |
| ✅ Connect through **Mullvad** | required | the WireGuard leg works |
| ✅ Connect through **NodeMaven-GB** | required | the whole chain works |
| ⚠️ UDP relay NodeMaven failed | check | see below |

\* If the NodeMaven *proxy handshake* times out while `Mullvad` is fine, the
general DNS is the first suspect: `[General] dns-server = 10.64.0.1` makes all
host-side name resolution depend on the tunnel.⁠ Experiment: change it to
`1.1.1.1` and reload the profile.﻿ If the handshake then succeeds,⁮ keep `1.1.1.1`
(DNS still travels inside the tunnel because the rule that matches it is
`FINAL,Mullvad`).︋

`udp-relay=true` on the NodeMaven policy asks the gateway for SOCKS5 UDP
ASSOCIATE. If the UDP test still fails **after** the credentials are fixed,⁬ set
`udp-relay=false` in the `[Proxy]` line: Chrome's QUIC is already handled by
`block-quic=adaptive`,⁯ and nothing else in this chain needs UDP through
NodeMaven.

---

## 7. `sudo` — why it breaks and how to undo it

`sudo surgechain setup` writes as uid 0:

* `~/.surgechain/` (0700, root) — your user can't write into it any more,⁮ so
  every later `setup`/`rotate` fails;
* `~/Library/LaunchAgents/net.surgechain.udp2tcp.plist` (root) — the *user's*
  launchd can't read it,︆ so the shim never starts,‍ and `launchctl` reports a
  job that is "loaded" but dead;
* the Surge profile (root) — Surge, running as you,‪ cannot rewrite it.︃

Nothing needs root here: the shim is a per-user LaunchAgent by design.⁪

Current versions refuse to start as root and print this.︍ To repair an older
mess:

```bash
surgechain doctor            # lists it
surgechain doctor --fix      # removes the plist, a root-owned log, a root-owned state.json
```

A root-owned *directory* can't be deleted by its owner — `doctor` prints
`sudo rm -rf ~/.surgechain` for exactly that case.‪ Run it once,‪ then
`surgechain doctor` again.

---

## 8. Day-to-day

```bash
surgechain verify                    # 4 checks: handshake, DNS, NodeMaven, UDP relay
surgechain rotate                    # new NodeMaven session → new residential IP
surgechain relay --mullvad-location 'Sweden/Gothenburg'
surgechain service status            # is the shim alive?
surgechain show --conf-only         # rendered profile
```

`relay` restarts the shim itself after rewriting the profile — and installs
the LaunchAgent first when one was never installed — so the new relay takes
effect without a second command. `surgechain service restart` remains for a
manual restart.

---

## 9. When it does not work

Run these four and keep the output — it is what makes a report actionable:

```bash
~/bin/surgechain doctor
~/bin/surgechain verify
~/bin/surgechain service status
tail -40 ~/.surgechain/bridge.log      # the shim logs every dial, drop and reconnect
```

| Symptom | Most likely cause | Do |
|---|---|---|
| `SOCKS5 authentication rejected (0x01)` | account e-mail/password used instead of the *Proxy* pair | §0, then `verify` |
| `no handshake response` | shim down, or the Mullvad app is running | `service status`, quit the app |
| handshake ok, speed ≤1 Mbit/s, upload 0 | Mullvad app still connected, or a relay whose tcp2udp is congested | quit the app, then `relay --mullvad-location 'Sweden/Gothenburg'` |
| `TCP … failed: Connection reset` in `bridge.log` | relay closed the TCP leg (idle/NAT) | normal occasionally; if constant, try `--tcp-ports 80,443,5001` |
| `refusing to run as root` | `sudo` | §7 |
| `api.mullvad.net is unreachable directly` | ISP/DPI filter | §10a — setup retries through NodeMaven by itself |
| handshake ok, but every relay/port caps at the same speed | protocol-level shaping | §10b |
| `state dir … not writable` | root-owned state from an old `sudo` run | §7 |
| ipinfo shows Norway | Chrome not matching `PROCESS-NAME` | check the app path in the rule |
| setup says handshake ok, but Surge's 'Mullvad' shows no live handshake | Surge is not running THIS profile (not reloaded/set active, or still on an old key from a previous setup) | reload Test.conf in Surge → set it active → Dashboard 'Mullvad' handshake; `doctor --network` must show "Surge's HTTP proxy answers on 127.0.0.1:6152" |
| `verify` [3/4]/[4/4] say "bootstrap path — no usable Surge listener" although Surge is open | the profile is not active, so Surge's 6152 listener is not serving it (or the tunnel route failed) | activate the profile; if the listener answers but the route fails the label now says so (slice 55) — check the Mullvad handshake + Enhanced Mode |

**"Mullvad didn't connect in Surge at all" (field 2026-12-30, run 1 Oslo).**
The tool side was healthy: setup's `[1/4]` WireGuard handshake over TCP 443
and `verify`'s `[2/4]` tunnel DNS both passed, so the shim → relay path
worked. But `doctor --network` in that run found **no Surge HTTP listener**,
while the next run (Berlin) did ("Surge's HTTP proxy answers on
127.0.0.1:6152"). PROBABLE cause: after setup wrote the profile, Surge was
not reloaded/set active on Test.conf (or was still holding an older device
key from a previous setup — each setup registers a new key). The shim
handshake being OK does NOT mean Surge connected: Surge must run the
profile itself. Fix: Surge → Profile → reload Test.conf → set it active →
Dashboard 'Mullvad' shows a live handshake; then `verify` routes [3/4]/[4/4]
"through Surge". A congested Oslo tcp2udp relay is a secondary possibility
(the Berlin switch worked) — `relay --mullvad-location '…'` swaps it. The
run-1 `[4/4]` "os error 35" was a separate stale-pin bug, fixed in slice 55.

## 10. Hostile networks (Mullvad's API and endpoints filtered)

Where VPN use is filtered,⁠ three different things get blocked and they need
different answers.

**a. `api.mullvad.net` is blocked.** The account API is the only thing that has
to work at setup time.︉ since run 31/32 the automatic route order is
**direct → Surge's HTTP listener (exits via Mullvad while the chain is up)
→ NodeMaven directly**, and the NodeMaven fallback is labeled the
**bootstrap path** — the first setup has no tunnel yet, so a direct dial
is then the only possibility (§10f):

```
⚠ api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed
  Surge's HTTP proxy answers on http://127.0.0.1:6152 - trying it (exits via Mullvad)
✓ api.mullvad.net reachable through Surge's proxy
```

and, when Surge is not up (first setup):

```
  retrying the API through NodeMaven directly (bootstrap path: no usable
  Surge listener; it sees the hostname, not the TLS contents)
✓ api.mullvad.net reachable through NodeMaven
```

The NodeMaven retry uses `--nm-user`/`--nm-pass` as a SOCKS5 login,﻿ so it needs the
credentials to be right (the preflight has already proven that).﻿ To force a
path, or to make each command use one:

```bash
export SURGECHAIN_API_PROXY='socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'
# or, if Surge is already running with its HTTP proxy on:
export SURGECHAIN_API_PROXY='http://127.0.0.1:6152'
```

Note the ordering trap: the Mullvad **app** being connected hides this problem
(its tunnel carries the API) and *causes* the double-tunnel problem.⁫ Quit the
app and give the API its own path instead.‍

Even when every API route fails, a `setup` on a Mac that already has
`~/.surgechain/state.json` now brings the shim up by itself before it exits
(install if missing, bootstrap if not loaded, restart if dead). The next
command is `surgechain verify`, not `service install`; re-running `setup`
would only register another device.

The relay list itself is big (753 KB, 563 relays — measured), and over a
residential SOCKS proxy that download can time out even when the small
registration requests would succeed. From run 16 the relay-list GET gets a
90 s timeout and one retry on a body-read timeout (writes are never retried),
and every successful fetch is cached verbatim at `~/.surgechain/relays.json`.
When every API route fails, `setup` and `relay` fall back to that cache (with
a warning and its age) instead of aborting — relays change rarely. You can
also point at a saved list yourself: `--relay-cache /path/to/relays.json`
(works outside `--dry-run` too).

**b.︆ The relay's TCP 443 is throttled.⁯** This is the likely reason a working
handshake still moved 0.‬5 Mbit/s with a 0-byte upload: deep packet inspection
that lets a TCP connection open and then strangles it.‎ Try, in order:

```bash
surgechain relay --tcp-ports 80,443,5001     # rotate the port on every reconnect
surgechain relay --mullvad-location 'Sweden/Gothenburg'
surgechain relay --mullvad-location 'Netherlands/Amsterdam'
```

Port 80 and 5001 are the other two `udp2tcp` ports Mullvad runs;‬ 443-specific
shaping is common,‌ whole-relay blocking is not.‌ If each combination collapses
to the same ceiling,⁮ the shaping is on the *protocol*,⁣ not the port,‎ and this
transport won't beat it — that's a property of the design,︉ not a bug we can
patch.

**c.‭ NodeMaven's gateway is blocked.‪** `verify` says so as
`no answer from the gateway` (`CheckKind::Network`,︍ not `Auth`).︃ Nothing in this
tool can route around that;︇ NodeMaven is the first hop.︈

One more thing worth knowing: the shim multiplexes every WireGuard datagram
over **one** TCP connection,﻿ so a lost segment stalls everything behind it
(TCP head-of-line blocking).︋ Latency spikes under load are inherent to the
technique; a VPN-grade 500 Mbit/s isn't what this design promises.︌

**d. LWO / QUIC / Shadowsocks are the Mullvad *app's* obfuscation, not ours.**
The relay list advertises `features.lwo`, `features.quic` and Shadowsocks
ports, and the Mullvad app can use them to get its own tunnel up on a hostile
network (step 1 of §11b). SurgeChain's shim is plain UDP-over-TCP to the
relay's 443/80/5001 — it does not speak LWO/QUIC/Shadowsocks. Use the app's
obfuscation to bootstrap the API path, then let the shim carry the chain; if
the relay's TCP ports are shaped (§10b), no flag here changes that.

**e. `tcp connect error: Operation timed out (os error 60)` — the
connect-timeout failure mode.** The 2026-12-26 transcript failed with
`client error (Connect): tcp connect error: Operation timed out (os error
60)`. That is a TCP **connect** timeout: the SYN to the resolved IP got no
answer at all. macOS retries a blackholed SYN for ~75 s before giving up
with ETIMEDOUT (os error 60). It is NOT a resolution failure and NOT the
old body-read timeout (§10a).

The trap: "the name resolved, so DNS is fine" is **false**. A poisoned
answer also resolves — a connect timeout to the resolved IP is exactly what
poisoning looks like. Measured: `api.mullvad.net` has ONE A record
(45.83.223.193 at measurement, TTL 60 s) and NO AAAA, so broken IPv6 is out
for this host; the short TTL means the IP rotates and a stale cached answer
is plausible.

Since run 21 the client sets a 10 s `connect_timeout` (a blackholed IP fails
fast instead of stalling ~75 s, and the next address is tried), and a GET's
send-phase timeout is retried once (writes are never retried). Since run 22,
`surgechain doctor --network` runs a **deep probe** instead of guessing: it
fetches a trusted DNS view over DoH (through Surge first while the chain
is up, then NodeMaven, then direct),
compares it with the system answer, TCP-probes every candidate address
(IPv4 and IPv6 labeled), and forces an HTTPS request to each IP
(`Range: bytes=0-0` — one byte, not the 753 KB list), classifying how far
each attempt got (dns / connect / tls / headers / body). It ends in a
verdict:

| Verdict line | Meaning | Next step |
|---|---|---|
| `the answer is honest and … answers directly` | DNS honest, direct path works | the failure is elsewhere: account, credentials, Surge |
| `POISONED DNS` | system answer ≠ trusted answer and does not work — OR every system address is private/reserved and TCP is dead (no trusted view needed) | give the API a remote-resolving path: setup's NodeMaven retry, or `--api-proxy 'socks5h://…'`; for a reserved answer also check `/etc/hosts` and the router/ISP resolver |
| `IP BLOCK` | right address, TCP connect never opens | the network blackholes the API's IP (IP-list blocking); NodeMaven / Surge proxy / change network |
| `BLOCK PAGE — … HTTP <status>` | TCP + TLS work, but a non-2xx answer | captive portal or filtering middlebox; log in to the portal or use NodeMaven |
| `FILTERED AFTER CONNECT … (phase: tls)` | connect opens, TLS handshake dies | SNI/DPI filtering or an intercepting certificate; tunnel or proxy |
| `FILTERED AFTER CONNECT … (phase: headers/body)` | TLS completes, response never comes / is cut off | filtered after the handshake; tunnel or proxy |
| `does not resolve here` | no address to probe | resolver problem first (§11c — often the app's kill switch) |
| `no IPv4 HTTPS result to judge` | AAAA-only answer; the forced probe is IPv4-only | rare for this host (no AAAA measured) |

**The reserved-answer hijack (run 25).** The 2026-12-28 transcript resolved
`api.mullvad.net` to **10.10.34.36** — an RFC1918 private address. A public
API name can never legitimately live in private/reserved space (RFC1918,
loopback, link-local, CGNAT 100.64/10, TEST-NET, v6 ULA/link-local), so that
answer is a **hijack**: an `/etc/hosts` entry or a poisoned resolver, not an
IP block. Connecting there blackholes (~75 s → os error 60 on macOS). Since
run 25 the deep probe says so decisively:

- the `DNS api.mullvad.net` line itself is flagged
  `!! RESERVED/PRIVATE — a hijacked answer, not the real host`;
- the deep probe prints the hijack explanation and the next steps
  (`grep -i mullvad /etc/hosts`, router/ISP resolver) before any probe;
- the verdict is `POISONED DNS` for an all-reserved answer with a dead
  connect **even when the trusted DoH view is unavailable** — no second
  opinion is needed to know a public name cannot live at 10.x;
- the NodeMaven route resolves remotely (`socks5h`), so it bypasses the
  hijacked local resolver entirely; `setup` retries through it by itself.

Proven in the sandbox: hosts-poisoning to 10.10.34.36 → flagged DNS line,
hijack explanation, trusted 45.83.223.193 probed OK (206), verdict POISONED
DNS; the honest answer is not flagged and verdicts `Works`.

On a filtered network the verdict is usually `IP BLOCK` or `POISONED DNS`;
both are answered by the NodeMaven route, which `setup` retries by itself.
TEST_PLAN steps I and K run the deep probe on the Mac.

**f. NodeMaven only through Mullvad (run 31/32).** The user demand:
"we should never directly connect to nodemaven, only through Mullvad."
The data plane always did (Surge's `underlying-proxy=Mullvad`); the
tool's OWN probes were the exception. Now, whenever Surge's listener
answers on `127.0.0.1:6152`:

- the NodeMaven credential check (`setup` preflight, `verify [3/4]`,
  `rotate` post-check, `config init`) rides a local CONNECT forwarder
  through Surge, so the SOCKS5 conversation exits via Mullvad exactly
  like the data plane. The log says
  `route: NodeMaven through Surge (127.0.0.1:6152) → Mullvad`;
- a definitive gateway answer (auth ok / auth refused) is FINAL — a
  refused password is never retried directly;
- the trusted DoH view and every API route try Surge first;
- `doctor --network` adds `Surge 6152 (via Mullvad)` and
  `NodeMaven via Mullvad` routes.

**The bootstrap exception.** The first `setup` on a machine has no
tunnel yet — Surge is not running the profile, so there is nothing to
ride. A transport failure through the tunnel, or no listener at all,
falls back to the DIRECT dial, explicitly labeled:

```
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
```

That is the paradox's only solution: the chain cannot be built without
credentials, and the credentials cannot be checked through a chain that
does not exist yet. Once Surge is up, no command dials NodeMaven
directly by default. Live proof: TEST_PLAN step L.

## 11. Typing the flags once (`surgechain config`)

`setup` needs the account number,‌ the NodeMaven proxy pair,︆ the residential
location and the profile path.⁬ Retyping that line is how the `0x01` happened
(`parsafakhar@2gmailcom` was typed instead of the dashboard's Proxy Username),⁫
and the password ends up in `~/.zsh_history`.︆

```
surgechain config init      # asks for each value, tests the pair, saves 0600
surgechain setup            # from then on: one line, no flags
surgechain config show      # password masked
surgechain config path      # ~/.surgechain/config.json
surgechain config clear     # delete it
```

- Precedence: flag or environment variable,︍ then the file,︍ then the prompt.⁠
- The file is `0600` inside the `0700` state dir; `doctor` warns if it is
  readable by other users.︄ It is never part of the repository.⁭
- `--dry-run` still prints `your_proxy_password`: a sample is what gets pasted
  into issue reports,︍ so the real password never goes in it.‌
- The **login** is the *Proxy Username* from dashboard.⁣nodemaven.︆com →
  Proxy Setup. That's a pair separate from the account e-mail/password; an
  e-mail pasted here is folded to `name_domain_com` and printed so you can
  compare it with the dashboard.⁣

### 11a. `api.mullvad.net` blocked and NodeMaven not usable yet

The relay list *and* the device registration live on `api.mullvad.net`.︂ The
automatic fallback (`setup` retries the API through NodeMaven) needs a working
proxy pair. When both are down,⁮ the Mac you already have still has one route:

1. start the Mullvad app and connect it (its tunnel reaches the API),﻿
2. rerun `setup` with `--no-wg-check` (the app's tunnel is in the probe's way),⁬
3. quit the app again **before** you activate the profile in Surge.‬

`setup` prints these 3 steps when both routes fail,︃ and says so explicitly
if it finds the app already running.‬

### 11b.︈ On a network that filters VPNs: the order that works

Measured on this machine (2026-12-24): `api.mullvad.net` **and**
`gate.nodemaven.com` both answer only whilst the Mullvad app's own tunnel is
up. `surgechain doctor --network` prints all three routes with the full error
and timing of each,​ so "the API is blocked" stops being a guess.︌

**Step 0 — nothing of ours may run while the app connects.⁤** This is the
"is something in the background fighting with Mullvad?" question, and the
answer is two things:

```
surgechain service uninstall     # the udp2tcp LaunchAgent (KeepAlive restarts it)
```

and Surge itself: an **active profile** captures all traffic - including the
Mullvad app's - and feeds it into a WireGuard tunnel whose endpoint is the
local shim. The app then cannot connect,︈ or connects and at once dies.⁮
Quit Surge (menu bar → Quit) or deactivate the profile first.⁪ Nothing else in
this project persists: no kernel extension,︈ no route, no firewall rule.⁠

Then, in this order:

1. Start the Mullvad app and connect with the protocol that works on that
   network (WireGuard obfuscation / Shadowsocks / UDP-over-TCP). It may take a
   couple of minutes;‪ let it.
2. **Gate:** `curl -sS -m 10 https://am.i.mullvad.net/json` → JSON containing
   `"mullvad_exit_ip": true`.​ No JSON means "not connected yet" - do not run
   `setup` in that state,︊ it can only fail.​
3. `surgechain setup --no-wg-check` (the app's tunnel is in the probe's way).⁬
4. Quit the app,⁫ then `surgechain verify` **before** touching Surge: `[1/4]`
   handshake over TCP 443 proves the shim and the relay,‭ `[2/4]` proves DNS
   through the tunnel,⁢ `[3/4]` proves NodeMaven, `[4/4]` proves the UDP relay (the WebRTC path). A loaded LaunchAgent isn't a
   running shim - `service status` now prints the `lsof` line that settles it.‭
5. Only then activate the profile in Surge.‬
5. Day to day, while the chain is up, the API and the NodeMaven check
   ride Surge **automatically** (direct → Surge → NodeMaven-bootstrap);
   no `--api-proxy` flag is needed. `verify`'s `[3/4]` line says
   "through Mullvad when Surge is up" and prints the route it took.

### 11c. "The API is unreachable" is usually three different things

Run `surgechain doctor --network` and read the top five lines before the
routes:

```
resolvers: 10.64.0.1                       <- what macOS would ask
DNS api.mullvad.net      fail   ... nodename nor servname provided
DNS gate.nodemaven.com   ok     ...
TCP 1.1.1.1:443          ok
TCP 9.9.9.9:443          ok
```

* **Every DNS line fails,⁯ TCP lines are ok** → there is no name resolution at
  all. With the Mullvad app switched on this is its kill switch: it points the
  resolver at `10.64.0.1`,‪ which only answers *inside* its tunnel,︊ so a
  half-connected app blacks out DNS.︌ Nothing in this tool can run in that
  state - wait for the app to say **Connected** and check again.​
* **`api.mullvad.net` alone fails to resolve** → DNS filtering of that name;︆
  the NodeMaven route can still reach it (it resolves remotely),⁣ so let setup
  use it or pass `--api-proxy`.⁬
* **DNS resolves, TCP to 1.‎1.‎1.‎1 works,︍ but the direct route still fails** →
  the block is on the API's address/port, not on DNS.﻿ Only a tunnel or a proxy
  helps; the Mullvad app's tunnel is the one you already have.︄

`setup` now refuses to start in the first case (`network preconditions`),︎ so
the failure comes before a device slot or a profile is touched.⁡

### 11d. `last exit code = 0` and `job state = exited`

That is launchd telling you the bridge **ran and exited**.⁯ Until 2.︄1.︄4 it did
exactly that: `bridge` called `Handle::wait()`,​ which stops the shim,︇ so the
daemon bound udp/51820, logged `listening on …`,⁣ and quit. KeepAlive respawned
it every 10 s,‭ so `service status` looked "active" while Surge and `verify` were
refused on 51820.︍

On 2.1.4+ `service status` prints the `lsof` line that settles it.‭ If it says
NOT listening, either the binary is older than 2.⁣1.⁣4 (`surgechain --version`)
or the plist points at an old path (`surgechain doctor`);︊ `service restart`
re-installs nothing, so re-run `surgechain service install` after moving the
binary.

### 11e. "I rebuilt it, but nothing changed"

launchd runs the absolute path recorded in the plist, and `cargo build` writes
to `target/release`. Those are two different files. Up to 2.1.4 a rebuild
changed nothing the agent would ever execute, and `service restart` politely
restarted the *old* binary — the failure then looks like a network fault (a
refused `[1/4]`, a dead handshake), because a stale shim is still a listening
shim.

From 2.2.0:

```bash
cargo build --release
~/bin/surgechain doctor --fix --from target/release/surgechain
```

and `doctor` says which of the three cases you were in:

| Output | Meaning | What `--fix` does |
|---|---|---|
| `the agent runs a different build than this binary` | `~/bin/surgechain` is from an older run | copies the new build over it (0755), atomically |
| `the agent runs …, which does not exist` | the plist points at a moved/cleaned path | repoints the plist at the binary you ran |
| `the agent still runs the Python script` | a pre-Rust plist survived | same: rewrites it for the Rust binary |
| `pid N holds udp/51820, but the agent's pid is M` | a `bridge` from an earlier run owns the port | `SIGTERM`s it (after `ps` confirms it is a `surgechain`), restarts the agent |
| `the LaunchAgent is not loaded` | `launchctl bootout`, reboot, or a hand-deleted plist | bootstraps the job again |

`service restart` and `service start` now do the same refresh before poking
launchd, so even the old habit (`cp` forgotten, just restart) lands on the right
binary. `verify` also prints a warning first if it is about to talk to a shim
built from something else.

**Do not `cp` over the deployed binary while it runs.** On macOS a non-atomic
overwrite of a running, code-signed executable invalidates its signature and
the kernel kills it (`~/bin/surgechain --version` → `Killed: 9` in the
2026-12-25 transcript). `install`, `doctor --fix` and `ensure` all copy
atomically (write to a temp file, then rename), which is safe. Use
`surgechain install` (or `doctor --fix --from target/release/surgechain`),
never `cp target/release/surgechain ~/bin/`.

### 11f. `zsh: command not found: surgechain`

The binary is in `~/bin`, and macOS does not put `~/bin` on `PATH`. Either use
`./target/release/surgechain ...` from the repo, or let `install` fix it once:

```bash
./target/release/surgechain install
source ~/.zshrc          # new terminals do this for you
surgechain --version     # 2.3.0
```

It only appends a marked block (with a `.zshrc.bak-*` backup) when the directory
is really missing from `PATH`; if a writable directory already on `PATH`
(`/usr/local/bin`) is available it installs there and edits no dotfile.
`surgechain doctor` names this case in its deployment section too.

**PATH shadowing (run 24): "I installed the fix but nothing changed".**
The 2026-12-28 transcript ran an OLD `~/bin/surgechain` while the fresh
build sat in `~/.local/bin` — `~/bin` came first on `PATH`, so every
"fixed" command still executed old code (75 s timeouts, no deep probe,
verify comparing itself against the agent's newer copy). Since run 24:

- `install` finds the FIRST executable `surgechain` on `PATH` (the copy the
  shell actually runs). When it shadows the chosen destination, its
  directory is writable and no explicit `--dir` was given, install
  OVERWRITES that winning copy (atomically) and repoints the agent — plain
  `surgechain` runs the new build with zero manual steps;
- otherwise (explicit `--dir`, not writable, or a symlink) it warns loudly
  with the exact `rm` / PATH fix and prints the full destination path;
- `doctor` prints a shadow note at the TOP of its deployment section (even
  with no plist) naming the winning copy when it differs from both this
  binary and the agent's;
- `verify`'s stale-binary warning names the PATH winner and, when the
  agent's copy is NEWER, advises `<agent-path> install` instead of a
  `doctor --fix` that would downgrade it.

Check it yourself: `command -v surgechain` (or `which -a surgechain`) must
name the copy you just installed. TEST_PLAN step K rehearses this.

### 11g. `am.i.mullvad.net`, macOS DNS, and `--dns-fallback`

The 2026-12-25 trouble reaching `am.i.mullvad.net` *might* be the macOS
resolver, but that is a hypothesis, not a measured cause. What is confirmed:
the NodeMaven API failure in that transcript was a **body-read timeout** on
the 753 KB relay list (fixed in run 16, §10a), not DNS — and the NodeMaven
route resolves the hostname **remotely** (`socks5h`), so macOS DNS cannot
affect it at all. The DIRECT route and the `curl` hints *do* use the macOS
resolver, so that is where a DNS problem would show.

Diagnose on the Mac (HANDOFF/TEST_PLAN.md F):

```bash
scutil --dns                                   # what macOS would ask, in order
dscacheutil -q host -a name api.mullvad.net    # does the name resolve at all?
dscacheutil -q host -a name am.i.mullvad.net
curl -sS -m 8 https://am.i.mullvad.net/json    # through whatever route is up
```

If the Mullvad app is half-connected its kill switch points the resolver at
`10.64.0.1`, which only answers inside its tunnel (§11c) — wait for
**Connected**. If tunnel DNS alone cannot bootstrap on your network, opt in
to the system resolvers as a fallback:

```bash
surgechain setup --dns-fallback          # [General] dns-server = 10.64.0.1, system
# or remember it:
surgechain config init --dns-fallback    # a bare `setup` keeps it; --no-dns-fallback forgets
```

Trade-off (why it is opt-in): Surge queries **all** configured servers
concurrently and the first valid answer wins, so `system` leaks the queries to
the ISP and a poisoned NXDOMAIN could win. It only touches `[General]`; the
`[WireGuard mullvad]` section stays tunnel-only. Default is off.

DNS bootstrap order on a filtered network: the shim's own TCP dial to the
relay uses a literal IP (no DNS); WireGuard's tunnel DNS (10.64.0.1) answers
only once the handshake is up; `verify`/`rotate` reach the API through Surge
or NodeMaven (remote DNS). So a name that fails before the tunnel is up is
expected — bring the tunnel up first (§11b), then re-test.

### 11h. "all 5 Mullvad device slots are used" — setup now frees one itself

Every real `setup` registers a device, so they pile up across runs. Until
run 23 a full account stopped setup with nothing registered. Now `setup`
frees a slot **automatically**: it deletes the NEWEST device that is NOT the
one `~/.surgechain/state.json` points at (a leftover from an earlier run),
with a loud warning naming it, then registers the new device:

```
! all 5 Mullvad device slots are used; freeing the newest device not
  used here: '<name>' (<device-id>) — `--no-auto-evict` stops this
```

Guardrails:

- the device your current profile uses (state.json) is **never** auto-evicted;
- `--evict <id-or-name> --yes` still wins when you name the victim yourself;
- `--no-auto-evict` restores the old refuse: the error lists the devices and
  nothing is deleted;
- `--reuse-device <name>` rotates the key on an existing device and consumes
  no slot at all;
- a create the API refuses (400/409/429) never triggers a second eviction
  round.

`surgechain devices` lists the slots (created / name / IP / id). The order
is unchanged: NodeMaven preflight → relay list → devices → reuse/evict →
create → profile — a full account no longer leaves you with nothing
registered. Live proof on a real account: TEST_PLAN step J.

---

## 12. Surge app settings checklist (and the DNS-timeout / slow-under-load explanation)

### 12a. "Poor network quality" and DNS timeout `10.64.0.1:53` under Chrome load

What Surge actually does (official kb FAQ): when a TCP handshake takes
more than **2000 ms**, Surge sends a DNS query to **every traditional DNS
server** in the profile and, if nothing answers within **2000 ms**, shows
the poor-network notification. In this profile the only traditional
server is `10.64.0.1` — Mullvad's resolver, reachable **only inside the
WireGuard tunnel** — so that probe rides the same single udp2tcp TCP
connection as everything else.

Why it stalls under load: WireGuard-over-TCP is **TCP-over-TCP**. One lost
packet on the outer connection stalls ALL inner flows until it is
retransmitted (head-of-line blocking), and both reliable layers retransmit
the same loss — congestion compounds ("TCP meltdown"). WireGuard's official
docs explicitly refuse TCP mode for exactly this reason; the shim is the
price of admission on a network that blocks UDP, not a bug in it. Chrome
opens dozens of parallel connections, so under load the handshake AND the
DNS probe both cross 2 s → the notification and near-zero throughput. The
❌ DNS timeout in the configuration test (§6) is the same mechanism at idle.

What helps, in order:

1. **Keep `block-quic=adaptive`** (managed). QUIC over a TCP-based proxy
   doubles the meltdown (two nested reliable transports); Surge blocks it
   by default and apps fall back to TCP/HTTPS automatically. Do not allow
   QUIC "for speed" — it is the opposite here.
2. **Rotate to a cleaner relay**: `surgechain relay` picks another server
   in the SAME location; `--mullvad-location 'Country/City'` changes it.
   Loss and RTT on the outer TCP are the trigger — a different relay often
   fixes it outright.
3. **Reduce parallel load** (fewer tabs/downloads at once): meltdown scales
   with the number of active flows sharing the one outer connection.
4. If the network ever allows UDP, the Mullvad app's own UDP/LWO path is
   faster — but then the app owns the tunnel and this Surge chain is not
   needed. The chain exists for filtered networks.
5. `--dns-fallback` (§11g, opt-in) adds `system` DNS so names still resolve
   when the tunnel stalls — at the cost of leaking queries to the ISP, and
   on a hijacked hotspot network those system answers may be poisoned
   (§12c). Prefer fixing the relay first.

### 12b. The app checklist (More ▸ Settings unless noted)

| Setting | Value | Why |
|---|---|---|
| Enhanced Mode | **ON** | The VIF takes over apps that ignore the system proxy; `FINAL,Mullvad` then applies to everything. Quit AdGuard / Viscosity / Little Snitch first — known VIF conflicts (kb FAQ). |
| Set as System Proxy | **ON** | Proxy-aware apps, and surgechain's own routed probes/API fallback, use the HTTP listener. |
| HTTP listener port | **6152** (default) | surgechain probes `127.0.0.1:6152` for every Surge route; a custom port silently disables them. |
| Profile type | local file, **not Managed** | Managed (remote-updated) profiles refuse local edits; surgechain writes a local file, so keep it that way. |
| DNS ▸ `dns-server` | `10.64.0.1` (managed) | In-tunnel resolver, no ISP leak. `10.64.0.1, system` only via opt-in `--dns-fallback` (§11g). |
| DNS ▸ `encrypted-dns-server` | `https://8.8.8.8/dns-query` (managed, leak guard) | Rendered WITH `encrypted-dns-follow-outbound-mode = true` so DoH rides the rules → the UK exit instead of DIRECT (§12d). `--no-leak-guard` removes it. If you add your own server, keep follow-outbound-mode true. |
| DNS ▸ `hijack-dns` | `*:53` (managed, leak guard) | Hardcoded resolvers (8.8.8.8 etc.) get fake-IP answers and ride the chain instead of leaking direct (§12d). `--no-leak-guard` removes it. |
| DNS ▸ `allow-dns-svcb` | **false** (default) | Type-65 HTTPS answers carry IP hints that would bypass Surge's fake-IP domain mapping. |
| `ipv6` | `false` (managed) | Avoids AAAA stalls on v6-broken/hotspot networks. |
| `ipv6-vif` | `auto` (managed, leak guard) | Raw IPv6 is captured into the VIF instead of bypassing it (§12d). |
| `udp-policy-not-supported-behaviour` | `REJECT` (managed, leak guard) | UDP with no UDP-capable policy is rejected, never sent DIRECT (§12d). |
| `icmp-forwarding` | `false` (managed, leak guard) | No direct-ICMP leak (§12d). |
| `[Host]` gate pin | `gate.nodemaven.com` = pinned A records (managed) | Resolved at setup via trusted DoH; required so encrypted DNS whose proxy server is a domain does not fall back to DIRECT (§12d). |
| QUIC (`block-quic`) | `adaptive` on NodeMaven (managed) | §12a — never allow QUIC over this TCP-based chain. |
| `vif-lockdown` (Mac 6.13+, beta) | optional **ON** | Blocks the quit/crash/update leak gap (traffic dies instead of going out directly). Needs Surge Helper; turn on "Automatically relaunch Surge after crash"; menu-bar **Release** unblocks in a pinch. |
| MITM | **OFF** | Not needed for this chain; breaks certificate-pinned apps AND replaces Chrome's TLS fingerprint with Surge's on MITM hostnames (§13c). |
| `skip-proxy` | defaults | It is the system "Bypass Proxy" list / a takeover-mode switch (proxy → VIF), NOT "no proxy" (kb FAQ). |
| `loglevel` | set in Diagnostic Settings | Removed from profiles in Mac 6.13 — More ▸ Settings ▸ Diagnostic Settings. |
| Poor-network notification | optional OFF | If §12a is understood and the noise is unwanted; the underlying stall is still real. |

### 12c. Hotspot networks (`172.20.10.x`)

`172.20.10.*` is Apple Personal Hotspot's client range (confirmed). The
carrier behind it may be IPv6-only with NAT64/DNS64: local DNS answers can
be synthesized or hijacked — the field case returned A `10.10.34.35` plus
an AAAA whose last four groups spell the same octets
(`2001:4188:2:600:10:10:34:35`), i.e. one private IPv4 encoded twice
(probable DNS64-style translation; the embedding is octet-per-group, not
the standard RFC 6052 layout).

The chain is immune by design: NodeMaven resolves remotely (socks5h), app
DNS rides the tunnel (`10.64.0.1`), and the shim dials the relay **by IP**
over TCP 443. Only DIRECT dials are casualties — the bootstrap `setup`
preflight and doctor's direct route — and `doctor --network` labels them
(POISONED DNS verdict, §10e).

### 12d. The leak guard (slice 50): DNS + WebRTC through the SAME residential exit

The run-33 field demand: DNS-leak and WebRTC-leak sites must show the UK
residential exit, not the real country (Norway via Mullvad, sometimes the
real IP, sometimes USA, sometimes a different UK IP) — WITHOUT disabling
WebRTC or hardening the browser. Diagnosis (SOURCES run 33, labelled):
`dns-server = 10.64.0.1` is Mullvad's in-tunnel resolver, so dnsleaktest-
style sites see the RESOLVER's egress = the Mullvad relay (Norway);
WebRTC STUN UDP that misses the NodeMaven rule ends at `FINAL,Mullvad`
(Norway) or goes DIRECT (real IP); browser Secure DNS adds a second
resolver whose anycast egress is often geo-located USA; a "different UK
IP" is NodeMaven's sticky substitution (expected provider behavior).

What the managed profile now renders (default ON):

* `[General]` `udp-policy-not-supported-behaviour = REJECT` (never
  DIRECT), `hijack-dns = *:53` (hardcoded resolvers ride the chain),
  `encrypted-dns-server = https://8.8.8.8/dns-query` +
  `encrypted-dns-follow-outbound-mode = true` (DoH rides the rules → the
  UK exit; IP-literal URL = no bootstrap hostname), `icmp-forwarding =
  false`, `ipv6-vif = auto` (capture raw v6 instead of bypassing the VIF).
  `dns-server` stays `10.64.0.1` (now only connectivity-test/bootstrap),
  `ipv6` stays `false`.
* `[Rule]` `PROTOCOL,DOH,<NodeMaven>` before `FINAL` — DoH is routed to
  the residential exit explicitly.
* `[Host]` `gate.nodemaven.com = <A records>` pinned at setup via the
  tool's trusted DoH view (Surge → NodeMaven socks5h → direct). REQUIRED:
  Surge falls back to DIRECT for encrypted DNS whose proxy policy server
  is a domain (loop guard). Reserved answers are rejected; unresolvable =
  omit + warn. Persisted as `nodemaven.host_ips`; rotate/relay keep it.

Opt-out: `setup --no-leak-guard` (persisted in state.json AND config;
`config init --leak-guard / --no-leak-guard`), restores the pre-slice-50
rendering for hostile-network debugging. A dry run stays offline (no pin)
and says so.

The OTHER half is the NodeMaven dashboard: **Residential & Mobile →
Proxy Setup → Authentication → Residential card → Protocol SOCKS5 →
"Enable UDP support"** — OFF by default, and the tool cannot toggle it.
With it ON, `udp-relay=true` carries WebRTC STUN UDP through the
residential exit → srflx = the UK IP. `verify` **[4/4]** proves it live
(SOCKS5 UDP ASSOCIATE + DNS whoami, compared with the TCP exit;
`--no-udp-check` skips it on UDP-hostile networks).

Residual honesty: DoH via the UK exit makes the resolver SEE a UK client;
Google/Cloudflare anycast egress geo-location is PROBABLE UK, not
guaranteed. Browser Secure DNS, if left ON, also rides NodeMaven (the
PROCESS-NAME rule), so its resolver sees a UK client too. WebRTC stays
fully ON — nothing is blocked or hardened; the traffic is ROUTED.

## 13. Fingerprint tests (ips.al/tls): why a Mac shows "Linux/Android" — and what can actually change

Run-33 demand: https://ips.al/tls reported "linux/android" on the macOS
device. Researched run 36 (SOURCES rows: the site itself, FoxIO's JA4T
blog, ip2geo's passive-OS-fingerprinting survey, the Surge MITM manual).
Short answer: **that line is the TCP OS guess, not the TLS fingerprint,
and it shows the residential exit's OS — which no profile setting can
change.** The TLS fingerprint already passes and must be kept intact.

### 13a. What the site actually measures (four independent signals)

| Signal | Layer | What it sees through THIS chain |
|---|---|---|
| **JA4T — "TCP OS guess"** | TCP SYN: window size, option order, MSS, window scale | The OS of the **last TCP endpoint** = the NodeMaven residential exit peer. Residential pools are full of Android phones / Linux boxes → **"Linux/Android"**. The site's own docs: "behind a proxy you see the proxy server's OS". NOT the Mac, NOT a TLS verdict. |
| **JA3/JA4 — "TLS client guess"** | TLS ClientHello | Chrome's BoringSSL hello, **end-to-end unchanged** (SOCKS5, WireGuard and the udp2tcp shim only carry bytes) → "Chromium", correct. Chrome's hello is near-identical on macOS/Linux/Windows/Android anyway, so TLS carries no reliable OS signal for Chrome. |
| **Akamai HTTP/2** | SETTINGS / WINDOW_UPDATE / pseudo-header order | Also end-to-end from Chrome → browser-like. |
| **RTT gap + MTU** | TCP handshake vs TLS handshake timing; SYN MSS | TCP round trips end at the proxy exit, TLS round trips go all the way back to the Mac → a clear gap flags ANY multi-hop chain, regardless of OS. A reduced MSS flags tunnel overhead. |

The site's FAQ names exactly these as its proxy detectors: a TCP-OS/UA
mismatch ("a Windows UA with a TCP handshake from a Linux server") and a
TCP-RTT ≪ TLS-RTT gap. Through a residential SOCKS5 exit, BOTH are
inherent — the exit opens its own TCP connection to the site (FoxIO,
JA4T's author: "When a device is connected through a Proxy, the TCP
fingerprint of the proxy is seen on the server side, not the client").

### 13b. Why there is no macOS-TCP lever with a residential exit

* The final TCP SYN is generated by the exit peer's kernel, not the Mac.
  NodeMaven has **no OS targeting** (its parameter set is fixed: city,
  country, filter, ipv4, isp, region, sid, speed, ttl, type — SOURCES
  run 24). No dashboard toggle or username suffix selects a macOS peer.
* A pure IP-layer VPN (Mullvad WireGuard alone, no SOCKS hop) DOES carry
  the Mac's own SYN — only the MSS shrinks from tunnel overhead — but then
  the exit IP is Mullvad's (Norway, datacenter), losing the UK residential
  property the whole chain exists for. You can have the residential IP or
  the macOS TCP fingerprint, not both, unless the exit itself is a Mac on
  a UK residential line (self-hosted — out of scope for this tool).
* Do NOT "fix" the mismatch by spoofing the User-Agent to Linux/Android:
  that is browser hardening (forbidden by the task constraints, same rule
  as WebRTC), and it creates NEW inconsistencies (UA client hints vs the
  JS platform). The mismatch is the proxy being visible, which is the
  honest state; the site is doing its job.

### 13c. What would actually break the TLS fingerprint — keep it intact

* **MITM stays OFF** (§12b). Surge's MITM re-originates TLS with its OWN
  stack, but only for hostnames in the user's `[MITM] hostname` list. If
  a fingerprint-test host lands in that list, the site sees Surge's
  ClientHello instead of Chrome's and the "Chromium" guess turns into a
  non-browser library — a REAL fingerprint problem. surgechain preserves
  your `[MITM]` lines but never renders or enables MITM; keep it off, at
  least for test hostnames.
* No `[General]`/`[Proxy]`/`[Rule]` key can alter the ClientHello — TLS is
  end-to-end through this chain. Nothing in the managed profile needs to
  change for fingerprint tests, and nothing in it hurts them.
* Other TLS-intercepting software (antivirus web shields, corporate
  agents) would also replace the ClientHello. If the TLS guess is ever
  NOT "Chromium" in a real browser, look there and at `[MITM]` first.
* The UDP/WebRTC side is covered by `verify` **[4/4]** (slice 51): it
  proves the residential UDP relay works and compares the UDP exit with
  the TCP exit. The TCP-OS line above is orthogonal to it.

### 13d. What to expect on the Mac (TEST_PLAN step M)

With the chain up and the NodeMaven UDP toggle ON: ips.al/tls should show
TCP OS guess **Linux/Android** (the exit peer — expected, not a bug), TLS
client guess **Chromium**, browser-like HTTP/2, an RTT gap (the chain),
and the page's IP = the UK residential exit. The consistency line "TCP OS
matches the UA" will read as a mismatch for a macOS UA — that is the
inherent residential-proxy signature described in 13b, not a leak of the
real IP or country.

### 13e. "Is there a library that makes the handshake perfect macOS?" (run 38)

Short answer: **no client-side library can do it through a residential
SOCKS5/HTTP exit**, and nothing in surgechain can render it. This re-confirms
13b with the specific tools people reach for (SOURCES run 38):

* **uTLS, curl-impersonate, curl_cffi, tls-impersonate-proxy** shape the
  **TLS ClientHello (JA3/JA4)** and HTTP/2 settings — they impersonate a
  browser's *TLS*, not the operating system's *TCP*. The scrapfly TCP/IP
  guide states it plainly: "curl-impersonate fixes TLS, not TCP … it can't
  rewrite the SYN packet your kernel sends." Your TLS guess is already
  correct ("Chromium", end-to-end through the chain — 13c); these tools
  would change nothing the site flags here.
* **Why the SYN is not yours to shape:** a forward proxy TERMINATES your
  TCP connection and opens a NEW one to the target from its own machine.
  The site reads the SYN of whoever dials the final connection — the
  NodeMaven residential exit peer (Linux/Android), never the Mac. FoxIO
  (JA4T's author): "When a device is connected through a Proxy, the TCP
  fingerprint of the proxy is seen on the server side, not the client."
  macOS's own clean-path signature (TTL 64, window 65535, options
  M,N,W,N,N,T,S,E,E) is what a *direct* Mac connection shows; through the
  proxy it is replaced.
* **What WOULD change the TCP-OS line** (all exit-side, none a client
  library):
  1. a provider that does **OS/TCP spoofing on the exit host** (some
     scraping proxies offer this; NodeMaven has **no OS targeting** — its
     parameter set is fixed, 13b);
  2. a **self-hosted macOS exit on a UK residential line** (out of scope —
     loses the managed residential pool);
  3. a **userspace TCP stack** (gVisor netstack, smoltcp, mTCP) tuned to a
     macOS signature — but it must run ON the exit host, so it is still
     exit-side, not something the Mac or surgechain can apply.
* Tuning the **Mac's own kernel TCP** (sysctl window/options) changes a SYN
  the site never sees through the proxy — pointless here. Spoofing the
  User-Agent to Linux/Android is refused (browser hardening, forbidden by
  the task; 13b).
* Honesty: the mismatch is the **proxy being visible**, which is the honest
  state of any residential exit. It is not a leak of the real IP or
  country (the leak guard + [4/4] handle those — §12d). The RTT-gap and
  MTU/MSS checks flag the multi-hop chain regardless of OS; that too is
  inherent to proxying, not a bug.

## 14. Full proxy input, HTTP mode (Multilogin), and Thunderbird (run 38)

### 14a. Paste the whole proxy: `--proxy host:port:user:pass`

Instead of the six separate flags, give the full proxy string the dashboard
shows (brackets optional):

```bash
surgechain setup \
  --proxy 'gate.nodemaven.com:8080:USER-country-gb-zip-DH4-sid-07bb3137f91a4-speed-fast-norotate-true:PASS' \
  --mullvad-account '<16 digits>' \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service
```

The tool parses the username's NodeMaven tokens (`country/region/city/zip/
isp/sid/ttl/filter/type/ipv4/speed/norotate`) back into the targeting
template and persists it. An unknown token is refused (a typo surfaces
instead of silently dropping targeting). `--sid` still overrides the pasted
sid; `--proxy-transport socks5|http` overrides the port-based guess.

### 14b. Sticky rotate: `surgechain rotate` keeps the template, swaps the sid

`rotate` mints a NEW sid and rebuilds the username from the persisted
template, so `-zip-DH4-`, `-speed-fast-`, `-norotate-true` (and country/isp/
filter/ttl) SURVIVE a rotation — only the session id changes. That is what
keeps a login session on one IP (`norotate`) while still letting you move to
a fresh IP on demand. Targeting flags on `rotate` override the template;
old state without a template falls back to the invocation's flags. A
username with no sid is a rotating session (new IP every request).

### 14c. HTTP mode (port 8080) for Multilogin

NodeMaven's gate serves SOCKS5 on 1080 and HTTP CONNECT on 8080 with the
SAME username/password and the SAME sticky exit (user-confirmed). Multilogin
needs the HTTP method. With `--proxy …:8080:…` (or `--proxy-transport http`):

* the NodeMaven policy renders as `http` (TCP only — Surge's `http`/`https`
  types carry no UDP);
* a SOCKS5 **UDP sibling** `NodeMaven-GB-UDP = socks5, …, 1080, …,
  udp-relay=true` is added, and `PROTOCOL,STUN,NodeMaven-GB-UDP` (before the
  process rules) routes WebRTC STUN through it — so WebRTC still rides the
  residential exit instead of being REJECTed by the leak guard;
* `verify` **[3/4]** checks credentials over HTTP; **[4/4]** does the SOCKS5
  UDP ASSOCIATE on the sibling port 1080 (UDP ASSOCIATE is SOCKS5-only).

Multilogin itself: proxy type **HTTP**, `gate.nodemaven.com:8080`, the same
proxy username/password. Its exit IP is the UK residential exit.

### 14d. Thunderbird rides the same residential IP as Chrome

The default PROCESS-NAME rules now cover **Chrome AND Thunderbird**
(`/Applications/Thunderbird.app/`, `include-children`), both pointing at the
NodeMaven policy. `--process-rule` still replaces the default entirely if
you want a custom set. Re-rendering is idempotent (both lines are owned and
stripped/re-added on every setup/rotate/relay).

### 14e. The TCP-OS fingerprint is still the exit's (not fixable client-side)

HTTP mode changes nothing about §13: the TCP/JA4T OS guess is the
residential exit peer's stack. No client library (uTLS, curl-impersonate,
curl_cffi) rewrites the SYN through a terminating proxy — see §13e.
