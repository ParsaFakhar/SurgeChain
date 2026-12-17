# surgechain — Mullvad WireGuard-over-TCP → NodeMaven residential,⁠ for Surge on macOS

One Python file,⁡ stdlib only, no root, no Homebrew, no third-party packages.⁢

```
Chrome ──► NodeMaven residential SOCKS5 ──► Mullvad WireGuard ──► internet
                                              │
                                    carried inside plain TCP
                                    (the obfuscation layer)
```

`surgechain.py` provisions the whole thing and **overwrites your `Test.conf` in place**
(timestamped backup kept): it mints a WireGuard key,‭ registers it on your Mullvad
account (evicting the newest device if all 5 slots are full),︂ picks a relay,⁯ builds the
NodeMaven username from a country/city you type,︇ writes the profile,‎ installs the local
UDP→TCP shim as a LaunchAgent,⁠ and verifies the path with a real WireGuard handshake.︊

---

## 1. Quick start

```bash
# put surgechain.py somewhere permanent, e.g. ~/bin/surgechain.py
chmod +x surgechain.py

python3 surgechain.py setup \
  --mullvad-account 1234567890123456 \
  --nm-user 'user@example.com' --nm-pass 'test-password' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service
```

Or just run `python3 surgechain.py setup --conf Test.conf` and **answer the prompts** —
it asks for the account number,‌ the NodeMaven user/password (hidden input) and the
residential location. Anything you pass as a flag isn't asked once again.⁪

Then in Surge: **Profile → reload `Test.conf` → set it active**,‍ enable Enhanced Mode,⁭
and open Chrome → `https://ipinfo.io`.︂ You should see the residential IP,⁠ not Mullvad's.

Dry run first if you want to see the file without touching your account:

```bash
python3 surgechain.py setup --dry-run --location 'Norway/Oslo' --conf /tmp/Test.conf
```

`Test.conf` in this folder is exactly such a dry-run sample (marked in its header):
the key and tunnel IPs in it are placeholders,⁤ everything else is real.︇

---

## 2. What it writes,︅ and why

| Your old line | New line | Why |
|---|---|---|
| `private-key = MJImuo…` | freshly generated key | minted locally, registered to your account via the API |
| `self-ip = 10.69.122.190` | the IPv4 Mullvad assigns to that key | `/32` stripped, as Surge wants a bare address |
| `self-ip-v6 = fc00:…` | the IPv6 from the same device | `/128` stripped |
| `peer public-key = jOUZjMq…` | the chosen relay's real pubkey | pulled from `api.mullvad.net/app/v1/relays` |
| `endpoint = 176.125.235.71:51820` | **`endpoint = 127.0.0.1:51820`** | Surge talks to the local shim; the shim owns the TCP connection to the relay |
| `…-country-gb-isp-bt-sid-1cf9f5ff0cfa4-…` | same grammar, new `sid`, country/city from `--location` | `rotate` gives you a new residential IP in one command |
| `NodeMaven-UK` | `NodeMaven-<CC>` (e.g. `NodeMaven-NO`) | policy name follows the country; the Chrome rule is rewritten to match |
| `loglevel = notify` | *removed* | **Surge Mac 6.13.0 removed `loglevel` from profiles** — it is ignored and dropped on save. Use More → Settings → Diagnostic Settings. |
| — | `tun-excluded-routes = <relay>/32` | keeps the shim's own TCP socket out of the VIF |
| — | `IP-CIDR,<relay>/32,DIRECT,no-resolve` **before** the Chrome rule and `FINAL` | keeps it out of the tunnel on the rule path too |

Everything else in your profile is preserved: `ipv6 = false`,‬ `dns-server = 10.64.0.1`,‬
`mtu 1280`,‬ `keepalive 25`,‬ `udp-relay=true`,‬ `block-quic=adaptive`,‬
`underlying-proxy=Mullvad`,‬ `FINAL,Mullvad`,‬ and your
`PROCESS-NAME,/Applications/Google Chrome.app/,…,include-children` rule verbatim.

Those last two bypass lines are the whole trick to avoiding a routing loop: without
them the shim's TCP connection to the relay would itself be sent into Mullvad,‭ which
needs the shim,︌ which needs the connection…‬

---

## 3. The obfuscation layer (UDP-over-TCP)

You ruled out LWO,‭ QUIC and Shadowsocks,︎ so this uses **udp2tcp**,‍ which Mullvad already
runs on every WireGuard relay:

* It listens on the relay's **WireGuard IPv4 address**,︋ TCP **443, 80 and 5001**.‪
* Wire format is trivial: `[2-byte big-endian length][UDP datagram]`,⁬ both directions.
* The relay decapsulates and forwards each datagram to its local WireGuard socket.⁠

Surge has no udp2tcp option,⁪ and it does not need one.⁮ The shim (`bridge`,︈ ~200 lines)
holds a loopback UDP socket and speaks that framing over TCP:

```
Surge WG ──UDP──► 127.0.0.1:51820 (shim) ──TCP 443──► relay ──UDP──► relay WireGuard
```

Properties that matter in practice:

* **Port fallback** 443 → 80 → 5001 (`--tcp-ports`),⁠ tried in order on every dial.‭
* **Redial on loss**: if the TCP stream drops,⁣ the next datagram dials a fresh one.⁮ The
  UDP port never changes,︇ so Surge never needs reconfiguring.‭ WireGuard retransmits the
  one packet that was in flight.‌
* **Session-aware reply routing**: replies are matched by WireGuard session index,‎ so a
  `verify` probe and Surge can share one shim without stealing each other's packets.‭
* `TCP_NODELAY` on, so handshakes aren't delayed by Nagle.⁬
* Traffic looks like an ordinary long-lived TLS-ish TCP/443 flow to a censor.‍ It is *not*
  TLS — it is raw WireGuard inside a length-prefixed stream.⁬ A DPI box that only blocks
  UDP and known VPN UDP ports will pass it;⁬ a box that does deep protocol classification
  on port 443 may not.︅ That is the honest limit of this method.‎

---

## 4. Commands

| Command | What it does |
|---|---|
| `setup` | provision everything, write the profile, (optionally) install the service, verify |
| `rotate` | new NodeMaven `sid` → new residential IP; rewrites the profile |
| `relay --mullvad-location 'Sweden/Gothenburg'` | new Mullvad exit and/or `--tcp-ports 80,443,5001` |
| `verify` | real WireGuard handshake through the shim + DNS through the tunnel + NodeMaven SOCKS5 check (that last one goes direct, not through Mullvad — it validates credentials/location, while Surge does the chaining) |
| `devices` | list your Mullvad device slots and show which one would be evicted |
| `evict [--name X \| --device-id Y]` | delete a device (default: the newest) |
| `locations` | every Mullvad WireGuard location you can target |
| `show [--conf-only] [--secrets]` | print the state (redacted by default) or the rendered profile |
| `service install\|start\|stop\|restart\|status\|uninstall` | LaunchAgent control |
| `bridge` | run the shim in the foreground (what the LaunchAgent runs) |

Useful flags:

* `--location 'Norway'`,︍ `'Norway/Oslo'`,︍ `'US/California/Los Angeles'`,︍ `'no'`,︍ `'no-osl'`
  — country names, ISO-2 codes, accents and multi-word cities all handled (`Malmö` → `malmo`,⁠
  `New York` → `new_york`).⁠ UK/USA aliases work.⁠
* `--isp bt`,⁠ `--zip 90039`,⁠ `--mobile`,⁠ `--ipv4-only`,⁠ `--ttl 3600`,⁠ `--norotate`,⁠
  `--rotating`, `--filter medium|low|high|none`, `--speed-fast` — NodeMaven username options.
* `--mullvad-location` accepts a country,︈ `Country/City`,︈ a location code (`no-osl`) or a
  hostname (`no-osl-wg-001`).⁤ Defaults to the same country as `--location`.​
* `--api-proxy http://127.0.0.1:6152` or `--api-proxy socks5://user:pass@host:1080` — for
  when `api.mullvad.net` itself is blocked.‎ Both pathways are implemented and tested.︎
* `--dry-run`,︎ `--relay-cache file.json` — no account writes / offline relay list.︉
* `--ask` — confirm before evicting a device (default is to evict without asking).︊
* `--no-wg-check`,︊ `--no-proxy-check`,︊ `--no-verify` — skip parts of the verification.⁢
* `--state-dir` — default `~/.surgechain` (`state.json` 0600, `bridge.log`,‬ plist).

Environment variables `MULLVAD_ACCOUNT`,︋ `NODEMAVEN_USER`,︋ `NODEMAVEN_PASS`,︋
`SURGECHAIN_API_PROXY` work in place of the flags.⁡

---

## 5. Device slots (read this once)

Mullvad allows 5 devices per account.﻿ `setup` lists them, and if all 5 are taken it
**deletes the most recently created one** and registers the new key in its place.︄ That
is what you asked for,︉ but "newest" is a heuristic — if you just added your phone,﻿ that
phone is the one that gets kicked.⁬

```bash
python3 surgechain.py devices                 # see the slots and which one is newest
python3 surgechain.py evict --name 'iPhone'   # or pick the victim yourself
python3 surgechain.py setup --ask …           # or get a y/N prompt before deleting
python3 surgechain.py setup --reuse-device 'Surge Chain' …   # rotate the key on an existing slot
```

`--reuse-device` is the polite option once you've run setup once: it PUTs a new pubkey
onto the existing device in place of creating/deleting anything.

---

## 6. Troubleshooting

**`verify` says "no handshake response"**
1. Is the shim up?‎ `python3 surgechain.py service status`,‎ or run `bridge` in a terminal
   and watch its log (`~/.surgechain/bridge.log`).︊
2. Try another port: `python3 surgechain.py relay --tcp-ports 80,443,5001`.⁫
3. Is the key actually registered?︉ `python3 surgechain.py devices`.︉
4. Is the relay bypass rule present and *above* `FINAL`?‎ `show --conf-only`.‎

**Handshake works in `verify` but Surge shows no handshake**
* Surge may dislike a loopback endpoint.‎ Bind the shim elsewhere on the loopback range
  and point the profile at it: `setup --listen-host 127.0.0.2 --listen-port 51820 …`
  (or use your Mac's LAN IP — but then anyone on that LAN can use your tunnel,⁯ so don't).
* Reload the profile after every rewrite;︂ Surge caches the parsed profile.︂

**Important caveat about `verify`**: the probe utilizes *the same static key as the profile*.⁭
If Surge is already running that profile,︍ the probe momentarily takes over the session
and Surge re-handshakes right after.⁢ `setup` therefore probes **before** writing the
profile. Use `--no-wg-check` if you wish to check only NodeMaven whilst Surge is live.‎

**Everything connects but Chrome shows the Mullvad IP**
The Chrome rule didn't match.⁭ Check the exact process path in Surge's Dashboard
(requests list shows the process),︂ then pass `--process-rule 'PROCESS-NAME,…'`.⁮

**NodeMaven "CONNECT refused … location may have no inventory"**
The country/city/ISP combination has no live IPs.⁬ Drop `--isp`,︌ drop the city,‬ or try
`--filter low`.︈ `rotate` also just picks a different session.⁬

**TCP-over-TCP performance**
This is TCP carrying TCP,⁢ so on a lossy line you can get retransmission stalls.⁠ Keep
`mtu = 1280`,⁣ prefer a nearby Mullvad exit,‎ and if your network kills long-idle TCP flows
try `--idle-reconnect 120`.⁣

**Surge 6.‬13.‬0 specifics**
`loglevel` in a profile is dead (moved to Diagnostic Settings) — that's why the generated
file no longer has it.︃ `tun-excluded-routes` only affects the VIF,︄ never Surge's proxy
listener, which is why the `IP-CIDR … DIRECT` rule is there as well.︇

---

## 7. What is tested,‭ and what isn't

`python3 test_*.py` — 154 checks, all passing, no account and no external network needed:

| File | Covers |
|---|---|
| `test_crypto.py` (14) | X25519 (RFC 7748), ChaCha20, Poly1305, AEAD (RFC 8439), KDF |
| `test_tunnel.py` (9) | full WireGuard handshake through the shim against a mock relay: mac1/timestamp verified, DNS answer decrypted, 300-datagram burst, redial after relay-side close, two concurrent peers |
| `test_config.py` (37) | location parsing, NodeMaven username grammar, profile rendering, rule ordering, atomic write + backup |
| `test_account.py` (28) | mock Mullvad API: token minting/caching, bad account, **newest-device eviction at the 5-slot cap**, key reuse, stale-list retry, chunked decoding, error bodies |
| `test_proxy.py` (19) | mock SOCKS5 + HTTP CONNECT proxies, bad credentials, refused CONNECT, and the NodeMaven check end-to-end over real TLS |
| `test_cli.py` (47) | `setup --dry-run` / `rotate` / `relay` / `show` / `verify` through `main()`, interactive prompts, file permissions, LaunchAgent plist validity |

Verified live against Mullvad's public API: the relay list (559 relays, 91 locations),
relay selection for a dozen country/city forms, and that TCP 80/443/5001 on Oslo relays
accept and silently consume length-prefixed WireGuard-shaped frames (which is what
`tcp2udp` does — an HTTP server would've answered).‎

**Not exercised, because it needs your account and your Mac:** real device
create/delete against Mullvad,︍ a handshake against a real relay,︉ NodeMaven's actual
credentials/inventory, and `launchctl` on macOS. The account error handling is written
against Mullvad's documented API shape and tested against a mock,︂ so if a real error body
differs you will see the raw HTTP status and body — send it to me and I'll adjust.⁠

---

## 8. Files

```
surgechain.py     the tool (stdlib only, Python 3.9+)
Test.conf         dry-run sample of what it writes into your profile
state.json        dry-run sample state (real one lives in ~/.surgechain/state.json)
test_*.py         the six test suites above
README.md         this file
```
