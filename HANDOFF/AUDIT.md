# Audit of `surgechain.py` (upstream commit d8eecdf) — Run 1

Scope: all 1970 lines of `surgechain.py`,⁪ the six `test_*.py` files, `Test.conf`,︌
`state.json`,︌ `README.md`.︌ Findings are labelled:

- **CONFIRMED** — reproduced by running code here,︅ or provable from the source text plus
  a published specification.︃
- **PROBABLE** — follows from documented platform semantics but was not executed here
  (no macOS, no Mullvad account,︆ no NodeMaven account).⁡
- **UNVERIFIED** — a risk that needs a live account/device to settle.︃
- **RECOMMENDATION** — no defect claimed;⁤ an improvement.

Reference line numbers are from the committed `surgechain.py` as cloned.

---

## 1. Confirmed bugs

| ID | Location | Status | Finding | Why it is a problem |
|----|----------|--------|---------|---------------------|
| A1 | `write_conf` L1076-1096, called from `cmd_setup` L1610, `cmd_relay` L1743, `cmd_rotate` L1716 | **CONFIRMED (reproduced)** | The Surge profile is **replaced wholesale** with `render_conf(state)`, a fixed template. Nothing from the existing file is read. | Demonstrated: a profile containing a user policy `MyOwnProxy = http, 1.2.3.4, 8080` is gone after `write_conf`. Every unrelated setting — other proxies, proxy groups, `[Rule]` sections, MITM, `[Host]`, `[URL Rewrite]` — is destroyed. The task explicitly requires that unrelated user settings survive. A backup is kept, so it is recoverable, but the program silently discards user state on four code paths. |
| A2 | `write_conf` L1094-1096 (`tmp.write_text` + `os.replace`) | **CONFIRMED (reproduced)** | The output file is created with the process umask (0644). An existing 0600 profile is **widened to 0644**. | Demonstrated: mode 0600 in → 0644 out. The same file contains `private-key` and the NodeMaven password in cleartext, so any other local account can read the WireGuard identity and the proxy credentials. A fixed `.tmp` name also makes two concurrent runs collide. |
| A3 | `_socks5_connect` L530-568; `_tunnel_connect` HTTP CONNECT L570-596 | **CONFIRMED (reproduced)** | A fresh `_Reader` is constructed for the SOCKS5 CONNECT reply and then **thrown away**; the raw socket is returned. Any bytes the proxy pipelined after the reply are lost. Same defect for the HTTP `CONNECT` header reader. | Demonstrated with a fake proxy that coalesces the CONNECT reply and the first payload bytes: the caller received `b''` instead of `b'PAYLOAD-FIRST-BYTES'`. Real proxies usually wait for the client, so this is intermittent, but when it happens the TLS handshake to `api.mullvad.net` (or to `ipinfo.io`) is truncated and fails with a confusing `SSL: WRONG_VERSION_NUMBER`-class error. |
| A4 | `cmd_relay` L1735-1739 + argparse L1870 | **CONFIRMED (from source)** | `--tcp-ports` has `default="443,80,5001"`, so `if args.tcp_ports:` is **always true**. | Every `relay` invocation overwrites `bridge.tcp_ports` and `relay.tcp_port` with the default list, discarding ports the user configured earlier. `relay --mullvad-location X` silently resets the transport ports. |
| A5 | `save_state` L988-997 | **CONFIRMED (from source)** | `p.write_text(json.dumps(state))` truncates in place; there is no temp-file-and-rename. `os.chmod(0o600)` runs **after** the write. | A crash/power loss between truncate and write leaves a zero-length or truncated `state.json` — i.e. the account number, device id, private key and relay are all lost in one go. Between `write_text` and `chmod` the file is 0644 while it holds the private key. State is also never `fsync`ed. |
| A6 | `service_ctl` `stop` L1370-1372 vs `PLIST_TEMPLATE` `KeepAlive` L1302-1303 | **PROBABLE (launchd semantics)** | `stop` runs `launchctl kill TERM gui/<uid>/<label>` while the plist declares `KeepAlive = true`. | launchd restarts a job whose `KeepAlive` condition remains true, so `service stop` reports "stopped" and the shim comes back. Correct teardown is `launchctl bootout gui/<uid>/<label>` (and `bootstrap` to re-arm), or `KeepAlive = { SuccessfulExit = false }`. Needs confirmation on the user's Mac. |
| A7 | `evict_newest` L728-741; argparse `--yes` L1902-1906 | **CONFIRMED (from source)** | `--yes` is `action="store_true"` **with `default=True`**, and `register_device(..., assume_yes=True)` is the default. `setup` therefore **deletes an existing Mullvad device without asking**. The help text says so ("evict the newest device without asking (default)"). | A destructive, irreversible, cross-device side effect (the deleted device may be the user's phone or laptop) is the default behaviour, triggered merely by having five devices. Violates the task's "never silently delete an existing active device". |
| A8 | `evict_newest` L730 (`max(devices, key=created)`) | **CONFIRMED (from source)** | The eviction policy picks the **newest** device, i.e. the one most likely to have just been created and be in active use, and the least likely to be stale. | The intent (free a slot cheaply) argues for the *oldest* / least-recently-used device. As written it preferentially destroys a working session, which can be another machine's tunnel created minutes earlier. |
| A9 | `build_nodemaven_username` L922-957, `base = re.split(...)` | **CONFIRMED (from source)** | The strip-regex only covers `-country-|-region-|-city-|-zip-|-isp-|-sid-|-filter-|-type-`; it omits `-ttl-`, `-ipv4-`, `-speed-`, `-norotate-`. | NodeMaven's documented parameter order includes all of those. Paste a dashboard username that carries `-ttl-8m20s` or `-ipv4-true` and the base keeps it, then the builder appends `-sid-…-ttl-30s`, producing duplicated/conflicting parameters. The gateway then applies whichever it scans first. |
| A10 | `parse_dns_answer` L403-441 (`i += 5` after the label loop) | **PROBABLE, low impact** | The question name is skipped by walking labels and then adding a fixed 5 bytes, so a compressed (0xC0) or malformed QNAME desynchronises the answer walk. | Only reachable from a hostile/broken resolver inside the tunnel and only affects the `verify` probe's display string. Still, the parser has no bounds-safe structure. |
| A11 | `_ip_checksum` L376-383 | **PROBABLE, latent** | `hdr[i + 1]` indexes past the end for an odd-length buffer. | Currently only ever called with the fixed 20-byte IPv4 header, so it cannot fire today; it is an accident waiting for the first caller that passes a different slice. |
| A12 | `http_json` L627-630 | **CONFIRMED (from source)** | `status = int(parts[1])` with no guard, and a 3xx response is funnelled into `HTTPError` (no redirect handling). | A proxy that returns `HTTP/1.1 200` without a reason phrase, or an HTML error page, raises `IndexError`/`ValueError` instead of a diagnosable error. `api.mullvad.net` does not redirect today, so this is robustness, not breakage. |
| A13 | `Mullvad.token` L692-702, `resolve_country` L890-901, `pick_relay` L777-819, `load_state` L981-986 | **CONFIRMED (from source)** | Library-level functions call `die()`, which raises `SystemExit`. | A `SystemExit` thrown from inside device registration can abort the process after a key was generated and after a device was created or deleted, with no unwind path and no cleanup. It also makes every one of these functions untestable in isolation without catching `SystemExit`. |
| A14 | `WGInitiator.consume_response` L336-359, `probe_wireguard` L443-497 | **CONFIRMED (from source)** | There is **no handling of a type-3 cookie reply** (64 bytes) and no retry with a valid `mac2`. `probe_wireguard` ignores anything that is not a 92-byte type-2 message. | WireGuard responders send a cookie reply under load or when flood-protected. The probe then reports "no handshake response", which the user reads as "the TCP path is blocked", i.e. the diagnostic lies exactly when it matters. |
| A15 | `Mullvad.me` L703-708 | **CONFIRMED (from source)** | `except HTTPError: return {}`. | An expired token or a revoked account is silently downgraded to "no data", after which `limit` falls back to 5 and the code may delete a device based on a wrong slot count. Auth failures must not be swallowed. |
| A16 | `register_device` L756-768 | **CONFIRMED (from source)** | On 400/409/429 it re-reads the device list and evicts with `limit = max(1, len(devices))`, i.e. "delete one more, whatever it is", then retries once. | If the retry also fails, the freshly minted keypair is discarded and the HTTPError propagates: the user is left with one fewer device and no tunnel. There is no compensation (re-create/restore) and no report of which device was destroyed. |
| A17 | `check_nodemaven` L1389-1450 | **CONFIRMED (by design)** | The NodeMaven password is sent with RFC 1929 username/password auth over **plain TCP** to `gate.nodemaven.com:1080`. | SOCKS5 user/pass is cleartext on the wire. Anyone on-path (hostile Wi-Fi, ISP) can read the residential-proxy credentials and resell the user's bandwidth. Surge offers `socks5-tls`; whether NodeMaven terminates TLS on the SOCKS port is **UNVERIFIED** and must be tested before changing the default. |
| A18 | `state.json` + `Test.conf` committed to the repository | **CONFIRMED** | Both files contain a WireGuard private key and a NodeMaven username/password in cleartext. | Public repo. Even if the `device_id` is the `dry-run` placeholder, the NodeMaven credential is a live-looking gateway credential and the private key is a valid X25519 scalar. **The user must rotate the NodeMaven password and delete/re-register the Mullvad device.** Values are deliberately not reproduced in this document. |

## 2. Protocol / API compatibility

Checked live on 2026-12-18 (see `SOURCES.md` for the exact probes).︆

| ID | Area | Status | Finding |
|----|------|--------|---------|
| B1 | Mullvad endpoints | **CONFIRMED OK** | `POST /auth/v1/token`, `GET /accounts/v1/devices`, `GET /accounts/v1/accounts/me`, `POST /accounts/v1/devices`, `GET /app/v1/relays` all exist and behave as the script assumes (401 unauthenticated, 400 `INVALID_ACCOUNT` for a bad account number, 200 for relays). **No endpoint rot.** The script's `400/401/403 → "check the 16 digits"` mapping is correct. |
| B2 | Relay JSON shape | **CONFIRMED OK** | `/app/v1/relays` returns `wireguard.relays[]` with `hostname`, `location`, `active`, `weight`, `ipv4_addr_in`, `ipv6_addr_in`, `public_key` on every one of 563 entries (522 active, 93 locations). Every key `pick_relay`, `cmd_locations` and `render_conf` read is present. |
| B3 | `hijack_dns` request field | **UNVERIFIED** | `POST /accounts/v1/devices` is sent `{"pubkey": …, "hijack_dns": false}`. The route exists; whether the field is still accepted (vs. ignored, vs. a 400) cannot be settled without an account. Sending an unknown field is usually ignored by DRF, so the risk is low. |
| B4 | tcp2udp ports | **CONFIRMED OK** | Mullvad's own hardening guide still says UDP-over-TCP is available on **80, 443 or 5001**. `UDP2TCP_PORTS = (443, 80, 5001)` is correct. |
| B5 | udp2tcp framing | **CONFIRMED OK** | `mullvad/udp-over-tcp` README: "16 bit unsigned integer in big endian byte order, specifying the length of the datagram". `struct.pack("!H", …)` matches. |
| B6 | WireGuard handshake | **PROBABLE-CORRECT** | Traced against the whitepaper: `Ci=HASH(CONSTRUCTION)`, `Hi=HASH(Ci‖IDENTIFIER)`, `Hi=HASH(Hi‖Spub_r)`; `KDF1(Ci,Epub_i)`; `KDF2(Ci,DH(Epriv_i,Spub_r))` then AEAD(static); `KDF2(Ci,DH(Spriv_i,Spub_r))` then AEAD(TAI64N); `mac1=BLAKE2s-keyed(HASH("mac1----"‖Spub_r))`, `mac2=0`; 148-byte message. Response: `KDF1×1 + KDF1×1 + KDF1×1` then **MixKeyAndHash** via `KDF3(Cr,Q)` → `(Cr,τ,k)` and AEAD of the empty string with `k`; then `Split()` = `KDF2(Cr,"")` → send/recv keys. The `kdf(c, Q, 3)` formulation is exactly Noise's `MixKeyAndHash`, not an error. Primitive KATs (RFC 7748 ×6, RFC 8439 ChaCha20/Poly1305) pass in the repo's own suite. Not validated against a live responder in this environment. |
| B7 | Surge `[WireGuard]` syntax | **CONFIRMED OK** | `private-key`, `self-ip`, `self-ip-v6`, `dns-server`, `mtu`, `peer = (public-key=…, allowed-ips=…, endpoint=…, keepalive=25)` all match the official manual. `dns-server` is what makes Surge classify the policy as a *general proxy policy* instead of a peer-to-peer policy — the script gets this right and it is essential. |
| B8 | Surge `[Proxy]` syntax | **CONFIRMED OK** | `Name = socks5, host, port, user, pass, udp-relay=true, underlying-proxy=Mullvad, block-quic=adaptive` matches `socks5, <host>, <port>[, <username>, <password>][, param=value…]`. `block-quic` accepts `adaptive` (iOS 6.0 / Mac 6.11+). |
| B9 | `block-quic=adaptive` / version floor | **PROBABLE, low** | `adaptive` requires Surge Mac ≥ 6.11. On an older Mac the key may be rejected. |
| B10 | MTU | **CONFIRMED OK — not a bug** | Surge documents `mtu` as **576–1420, default 1280**. The script's 1280 is the documented default and is conservative for the extra TCP+2-byte-frame encapsulation. Do not "fix" this. |
| B11 | NodeMaven username grammar | **CONFIRMED OK, plus A9** | Order `country, (zip | region, city), isp, type-mobile, ipv4-true, sid, ttl, filter, speed, norotate` matches the official "fixed order" exactly. `-filter-medium-speed-fast` is a documented combination, so emitting both is correct. `fmt_ttl(500) → "8m20s"` matches the doc's own example. 13-char SID matches. Ports 1080-2080 / 42000-43000 match. |
| B12 | NodeMaven SOCKS5 UDP | **UNVERIFIED** | `udp-relay=true` asks Surge to use SOCKS5 `UDP ASSOCIATE`. Whether NodeMaven's residential gateway implements it is untested here. If it does not, UDP/QUIC through that policy fails (QUIC is partly covered by `block-quic=adaptive`). |
| B13 | Loop prevention | **CONFIRMED OK, with a caveat** | No `underlying-proxy` on the WireGuard policy (correct — it would loop), `IP-CIDR,<relay>/32,DIRECT,no-resolve` plus `tun-excluded-routes` keep the shim's TCP out of the tunnel. Caveat: the relay IP is duplicated in `state.json` and in the rendered profile. If `relay` changes state but the profile write fails, the `DIRECT` rule keeps the **old** IP and the shim's new TCP flow is captured by the VIF → into `FINAL,Mullvad` → into the shim → loop. See D9. |

## 3. DNS — what `10.64.0.1` actually does

Prior research flagged `10.64.0.1` as a leak.⁡ Checked against the manual rather than assumed:

- `10.64.0.1` is Mullvad's resolver **inside** its tunnel.︊ In `[General]` it makes *all* Surge
  resolution go through the tunnel;⁢ in `[WireGuard mullvad]` it is what classifies the policy
  as a general proxy policy and is the resolver used *inside* the tunnel.‭
- Per the manual,⁬ `dns-server` is "unrelated to `underlying-proxy`" and queries to the WG
  policy's resolvers "travel through the WireGuard session".
- **No ISP DNS leak is present in the shipped configuration (CONFIRMED by construction).⁢**
  A query to `10.64.0.1` matches no earlier rule and reaches `FINAL,Mullvad`,︎ so it enters the
  tunnel. If the tunnel is down the query fails rather than falling back to the system
  resolver — fail-closed, which is the desired behaviour.​ Previous "10.64.0.1 leaks DNS"
  findings are **not supported** by the code or the manual and should not be repeated.‪
- **Real, narrower problems (CONFIRMED):**
  - **D1** The resolver path is the Mullvad exit while the payload path is the residential
    exit. Chrome's destinations therefore get DNS answers tuned for the datacenter country
    while the TCP flow leaves from a residential IP in a different country → wrong CDN/geo
    selection, and the site sees a mismatch. This is a correctness/consistency issue, not a
    leak of the user's real location. Whether NodeMaven re-resolves remotely (it does for
    SOCKS5 domain-type CONNECT, per the manual's `use-local-host-item-for-proxy` note) only
    partly mitigates it.
  - **D2** `10.64.0.1` is hardcoded into `[General]`.‌ Any relay/`--dns` change that is not a
    Mullvad in-tunnel resolver breaks *all* resolution with no diagnostic. It also means the
    profile is unusable the moment the shim is stopped.
  - **D3** `ipv6 = false` in `[General]` while `self-ip-v6` and `allowed-ips` include `::/0`:
    the v6 tunnel address is inert. Harmless but confusing; either drop it or set
    `ipv6 = true`.

## 4. Security weaknesses

Covered above as A2,​ A5, A17, A18. Additional, not already listed:

| ID | Location | Status | Finding |
|----|----------|--------|---------|
| C1 | `render_conf` L1041-1074 | RECOMMENDATION | `private-key` and the proxy password are embedded in the profile. Since Surge Mac 6.13 a `[Keystore]` item with `private-key-keystore-name` keeps the key out of the profile (which is what gets synced/shared/exported). Worth offering as an opt-in. |
| C2 | CLI L1839, L1840 | RECOMMENDATION | `--nm-pass` on the command line is visible in `ps` and shell history. Env vars (`NODEMAVEN_PASS`) and a prompt are supported; the flag should be documented as discouraged. |
| C3 | `HTTPError` L500-505 | PROBABLE, low | Up to 400 characters of an API response body are embedded in the exception text and printed. A Mullvad error body can echo the account number. Scrub or truncate more aggressively. |
| C4 | `_print_next_steps` L1633, `build_state` L1540 | CONFIRMED, low | The **full NodeMaven username** (account name + country/ISP/SID) is printed to stdout and stored in `state`. Not a password, but it is the credential's identity half and it lands in shell scrollback and in `bridge.log`. |
| C5 | `install_service` L1319-1341 | RECOMMENDATION | The plist and `bridge.log` live under `~/.surgechain` (0700) — fine — but the log is never rotated and `KeepAlive` makes a crash loop fill the disk. |
| C6 | `cmd_show --secrets` L1808-1820 | RECOMMENDATION | Dumps every secret to stdout with no warning and no `--json` alternative. |

## 5. Performance and reliability

| ID | Location | Status | Finding |
|----|----------|--------|---------|
| D4 | `Udp2Tcp.run` L1224-1260 | **CONFIRMED (from source)** | The UDP receive loop is single-threaded and calls `sock.sendall()` inline with **no send timeout** (`settimeout(None)` in `_dial`). If the relay stops reading, `sendall` blocks forever and the loop stops reading UDP; WireGuard keepalives and handshakes are then dropped and the tunnel appears dead with no log line. **This, not the framing, is the real bottleneck.** |
| D5 | `run` L1247 (`_ensure` → `_dial`) | **CONFIRMED (from source)** | A TCP reconnect is performed **inline on the packet path**, blocking for up to `connect_timeout × len(ports)` = 3 × 8 s = 24 s. macOS's default UDP receive buffer is small (tens of KB), so every in-flight WireGuard packet is lost during the redial. |
| D6 | `_reader` L1183-1199 | CONFIRMED | No framing sanity check: `n == 0` is accepted and a zero-length datagram is forwarded to the last peer. `n` is only bounded by the u16 itself. |
| D7 | `_dial` L1160-1176 | CONFIRMED, low | `SO_KEEPALIVE` is enabled but the OS defaults apply (macOS: 2 h idle before the first probe). A silently dropped NAT mapping therefore lingers for hours; there is no application-level keepalive. |
| D8 | `stats` L1124, `_reader`/`run` | CONFIRMED, low | `self.stats[...] += 1` is executed from two threads with no lock, and `last_rx` is written by the reader and read by the loop. Benign under CPython's GIL for a diagnostic counter, but it is unsynchronised shared state. |
| D9 | `write_conf` failure paths L1610/L1743 | **PROBABLE** | If the profile write fails after `save_state` succeeded, `state.relay.ipv4` and the profile's `IP-CIDR … DIRECT` rule disagree. The shim then dials an IP the profile does not exempt → VIF capture → `FINAL,Mullvad` → shim → loop (and a leak if the loop is broken by a re-handshake). The two values should be derived from one source at load time, or the write should be transactional with the state update. |
| D10 | `cmd_relay` L1746-1748 | PROBABLE | `time.sleep(1.0)` then probe. `launchctl kickstart -k` + interpreter startup + `bind()` may take longer; the probe then races the restart and reports a false failure. |
| D11 | `_verify`/`probe_wireguard` L1652-1687 | **CONFIRMED (by design, documented in the source)** | The probe reuses the *same* static key as Surge, so it steals the live WireGuard session and Surge must re-handshake. The code comments admit this and offer `--no-wg-check`. A verification command that breaks the thing it verifies is a design wart. |
| D12 | `Udp2Tcp` overall | **KNOWN LIMITATION, not a bug** | One TCP connection carries all WireGuard datagrams, so TCP head-of-line blocking and retransmission stalls apply to loss-tolerant UDP traffic. This is inherent to the obfuscation technique and cannot be "fixed"; it should be documented honestly. |
| D13 | whole shim, Python | **PROBABLE, unmeasured** | Per datagram the shim costs two syscalls plus interpreter work (~30-50k pps at best). A 1 Gbit/s flow with 1280-byte payloads needs ~90k pps. The Rust rewrite removes this ceiling; the Python number is not measured here. |
| D14 | `_dial` L1160-1176 | CONFIRMED, low | Only `relay.ipv4` is dialled. A v4 outage blackholes the tunnel even though the relay has `ipv6_addr_in`. |
| D15 | `PLIST_TEMPLATE` L1294-1309 | RECOMMENDATION | `ProcessType=Interactive` is the wrong QoS class for a daemon (it disables App Nap at a battery cost); `Background` is the documented choice. No `ThrottleInterval`, so a broken start retries every 10 s forever. |
| D16 | `save_state`/`load_state` | CONFIRMED | No schema version check beyond an unused `version` string; a future field rename silently produces `KeyError` at an arbitrary later point. |

## 6. Optional architectural improvements

| ID | Recommendation | Rationale |
|----|----------------|-----------|
| E1 | Split the 1970-line module into `crypto`, `wireguard`, `udp2tcp`, `socks5`, `mullvad`, `relay`, `surge` (config model + renderer + **merger**), `state`, `service`, `cli`. | The current file mixes argparse, a daemon, a hand-written crypto stack and a config renderer; nothing is independently testable. |
| E2 | Return `Result` instead of `SystemExit` from library code, and map to exit codes only in `main`. | See A13. Enables the unit-test matrix the task asks for. |
| E3 | Make profile updates a **merge**, not a render: parse the existing `[Section]` blocks, replace only the keys the tool owns (its own `[Proxy]` line, its own `[WireGuard <name>]` section, its own three `[Rule]` lines), leave everything else byte-identical. | See A1. This is the single most valuable behavioural change in the port. |
| E4 | Idempotent ownership markers: a comment line such as `# surgechain:managed` around the block the tool owns. | Makes rewrite repeatable and lets `--uninstall` remove exactly what it added. |
| E5 | Atomic, permission-preserving writes everywhere (`O_TMPFILE`/`NamedTempFile` in the target directory, `fchmod 0600`, `rename`), plus `fsync` of file and directory. | See A2/A5. |
| E6 | Keep the private key out of the profile where possible (`private-key-keystore-name`, Mac 6.13+), behind a flag. | C1. |
| E7 | Structured logging with levels, a rotating file sink, and a strict rule that no key/password is ever interpolated. | C5, and log hygiene is a stated requirement. |
| E8 | Separate `--json` output for `devices`, `locations`, `show`, `verify` so the tool can be scripted. | Currently everything is human-formatted prose on stdout. |
| E9 | Add a non-destructive liveness check (TCP connect + a garbage frame, which the relay's tcp2udp forwards and WireGuard discards) and keep the disruptive handshake probe behind an explicit flag. | D11. |
| E10 | Record in state which device the tool owns (`device_id` is already there) and **only ever** delete that device, and only with an explicit confirmation. | A7/A8. This is the correct fix for device-slot exhaustion: never touch devices the tool did not create. |
| E11 | The repo's test suite is a homegrown `print("PASS")` harness with 145 assertions; it never asserts that the rendered config parses as Surge syntax, that user settings survive a rewrite, or that the shim handles a partial write. | The Rust port should use `cargo test` with real assertions, including a round-trip property test for the config merger. |

## 7. Things that are right and must not be "fixed"

Stated expressly so the port doesn't regress them:

- X25519, ChaCha20-Poly1305, Poly1305, BLAKE2s and the WireGuard KDF as implemented are
  correct (RFC 7748 / RFC 8439 KATs pass;︂ reviewed line by line against the whitepaper).‍
- The Noise IKpsk2 transcript,⁭ MAC1 construction, TAI64N layout, 148/92-byte message sizes
  and the transport header are correct.︄
- `udp2tcp` framing (2-byte big-endian length) is correct.
- The Surge WireGuard/SOCKS5/`udp-relay`/`underlying-proxy`/`block-quic` syntax is correct.︍
- MTU 1280 is the documented Surge default and is appropriate here.⁢
- NodeMaven username ordering,⁡ TTL formatting and SID length match current official docs.⁮
- Routing-loop avoidance is correct: no `underlying-proxy` on the WireGuard policy,‍ a
  `no-resolve` `DIRECT` rule for the relay IP,︄ and `tun-excluded-routes` as a second line.⁢
- Mutating `dns-server` is *not* a leak;︅ see section 3.﻿

## 8. What could not be tested here

`launchctl` behaviour, Surge profile loading,⁠ real WireGuard handshakes with Mullvad,⁭
Mullvad device create/delete, NodeMaven authentication and UDP ASSOCIATE.﻿ All are recorded
as test steps for the user's Mac in `HANDOFF/TEST_PLAN.md`.︃
