# SurgeChain

A WireGuard-over-TCP transport chain for **Surge on macOS**,⁡ with a NodeMaven
residential exit. Use Mullvad WireGuard on networks that block UDP,︅ and chain a
residential SOCKS5 proxy through the tunnel — without touching the remainder of your
Surge configuration.

## How it works

1. Surge's WireGuard policy sends encrypted WG datagrams to a **local
   UDP-over-TCP shim** (`surgechain bridge`,︃ run as a LaunchAgent).⁠
2. The shim frames each datagram (2-byte big-endian length) and carries it over
   plain TCP to a Mullvad relay's `tcp2udp` listener (ports 443 / 80 / 5001) —
   Mullvad's documented obfuscation for restrictive networks.⁢
3. A NodeMaven SOCKS5 policy rides the tunnel (`underlying-proxy`),︈ so traffic
   exits through a residential IP in the country you target.︎

Profile updates are **merges** inside `# surgechain:managed` markers (unrelated
settings survive byte-for-byte),︎ state is written atomically with `0600`
permissions, and no Mullvad device is ever deleted without an explicit target
plus `--yes`.‍

## Requirements

- Rust ≥ 1.75 (`cargo build --release`).︆ macOS for the LaunchAgent/Surge
  integration; the CLI itself builds and runs on Linux too.​
- A Mullvad account number,︆ a NodeMaven account,︍ and Surge Mac
  (**≥ 6.11** for `block-quic=adaptive`).⁠

## Build & install

```sh
cargo build --release
./target/release/surgechain install     # copy, PATH, LaunchAgent, shim - one command
```

`install` puts the binary in the directory the LaunchAgent already uses (or a
writable directory already on `PATH`, or `~/bin`), adds a marked `PATH` line to
`~/.zshrc` when it has to, repoints the agent at the copy, and makes sure
udp/51820 is really bound. After it, plain `surgechain …` works from any
directory, and `surgechain doctor --fix` is the deployment check (stale binary,
drifted plist, dead shim).

## Quick start

```sh
surgechain config init        # asks once, saves 0600, tests the proxy pair
surgechain setup              # every later run: one line, no flags
surgechain verify
```

The long form,︃ if you prefer flags or CI:

```sh
export MULLVAD_ACCOUNT=1234567890123456
export NODEMAVEN_USER=myuser NODEMAVEN_PASS='…'   # env beats --nm-pass (see Security)
surgechain setup --location "Norway/Oslo" \
    --conf "$HOME/Library/Application Support/Surge/Profiles/My.conf" \
    --install-service
surgechain verify
```

## Commands

| Command | Purpose |
|---|---|
| `setup` | Provision everything (device, keys, relay, shim) and merge the Surge profile |
| `rotate` | New NodeMaven session → new residential IP |
| `relay` | Switch Mullvad relay / TCP port |
| `verify` | Handshake + tunnel DNS + NodeMaven checks |
| `devices` | List Mullvad device slots |
| `evict` | Delete one explicitly named device (requires `--yes`) |
| `locations` | List Mullvad relay locations |
| `show` | Print state (redacted) or the rendered profile |
| `config` | Save the `setup` flags once (`init`/`show`/`path`/`clear`) |
| `install` | Put this binary on `PATH`, point the LaunchAgent at it, start the shim |
| `doctor` | Check the deployment (binary vs. plist vs. running shim) and, with `--fix`, repair it; also clears what a `sudo` run left behind |
| `service` | Control the LaunchAgent (`install/uninstall/start/stop/restart/status`) |
| `bridge` | Run the UDP-over-TCP shim in the foreground |

Examples:

```sh
surgechain setup --location "US/California/Los Angeles" --conf Test.conf --dry-run
surgechain setup --reuse-device my-laptop          # rotate key on an existing device
surgechain setup --evict <device-id> --yes         # explicit slot eviction (never automatic)
surgechain rotate                                   # fresh residential IP, same targeting
surgechain rotate --zip 10001 --ttl 600 --filter high
surgechain relay --mullvad-location no-osl          # keeps configured TCP ports
surgechain relay --mullvad-location "Norway/Oslo" --tcp-ports 443,80
surgechain verify                # full probe (takes over the live WG session briefly)
surgechain verify --tcp-only     # non-destructive: TCP connect to the relay ports only
surgechain devices
surgechain evict --device-id abc123 --yes
surgechain evict --name old-phone --yes
surgechain locations
surgechain doctor --network        # try direct / NodeMaven / Surge 6152 and show every error
surgechain config init             # save the flags (0600), test the pair
surgechain config show            # password masked; --secrets on a terminal only
surgechain show                  # secrets redacted by default
surgechain show --conf-only      # rendered profile
surgechain show --secrets        # deliberate opt-in; prints keys/passwords
surgechain service install && surgechain service status
surgechain service stop          # bootout (KeepAlive-safe), not kill TERM
surgechain bridge --quiet        # foreground shim (the LaunchAgent runs this)
```

Useful flags: `--state-dir` (default `~/.surgechain`),⁮ `--api-proxy` (route
`api.mullvad.net` through Surge, e.g. `http://127.0.0.1:6152`),︌ `--no-wg-check`
(skip the session-disrupting probe),︈ `--no-proxy-check`,︈ `--dry-run` +
`--relay-cache relays.json` (offline setup), `--mullvad-location` accepts
`Norway`,︈ `Norway/Oslo`,︈ `no-osl` or `no-osl-wg-001`.︋

## Environment variables

| Variable | Meaning |
|---|---|
| `MULLVAD_ACCOUNT` | 16-digit account number (alternative to `--mullvad-account`) |
| `NODEMAVEN_USER` | NodeMaven base username (alternative to `--nm-user`) |
| `NODEMAVEN_PASS` | NodeMaven password (alternative to `--nm-pass`) |
| `SURGECHAIN_API_PROXY` | Default for `--api-proxy` |

`surgechain config init` writes `~/.surgechain/config.json` (0600) instead of
utilizing environment variables;⁮ a flag or an environment variable still wins over
the file. `doctor` reports it if the file is readable by other users.︄

## Read this first

`RUNBOOK.md` is the step-by-step manual: preconditions (the Mullvad **app must be
quit**), the order to do things in,⁭ what Surge's configuration test is allowed to
report as ❌,⁡ and how to repair a `sudo` run. `--dry-run` previews the profile
without writing anything.︉

## macOS notes

- The LaunchAgent plist runs the **binary itself** (`bridge`),⁠ with
  `ProcessType=Background` and `ThrottleInterval=10`.⁮ `stop`/`uninstall` use
  `launchctl bootout` so `KeepAlive` cannot resurrect the shim.⁫
- After installing, validate on your Mac: `surgechain service status`,︄ load the
  merged profile in Surge once,︌ then `surgechain verify`.︋
- `block-quic=adaptive` needs Surge Mac ≥ 6.︃11;︃ on older versions change it to
  `on`/`off` in the managed proxy line.⁫
- Profile writes are atomic (`0600`),‍ a stamped backup is kept,︊ re-running is
  idempotent, and `remove_managed`-style cleanup only touches managed blocks.︂

## Security

- **Earlier commits of this repository contained a NodeMaven password and a
  WireGuard private key.︂** Rotate the NodeMaven password and delete/re-register
  the Mullvad device — removing files does not erase git history.︉
- Prefer `NODEMAVEN_PASS` (env) or the interactive prompt over `--nm-pass`,﻿
  which is visible in `ps` and shell history.‎
- State lives in `~/.surgechain` (dir `0700`,︇ files `0600`,‬ atomic writes);
  `show` redacts secrets unless `--secrets` is given. SOCKS5 auth to NodeMaven
  is cleartext by protocol design (see limitations).

## Tests

`cargo test` runs 185 tests: crypto known-answer tests,︎ full Noise IKpsk2
handshake vectors, replay-window tests, TCP framing + shim loopback
integration, SOCKS5 and Mullvad fake-server tests,⁣ Surge merge/permission
tests, state round-trip tests,​ CLI parse tests.⁫

## Known limitations

- SOCKS5 username/password auth to NodeMaven is cleartext on the wire
  (RFC 1929 over plain TCP — a property of the service,︊ not of this tool).︊
- IPv4-only relay dial;︋ no `--json` output yet; `bridge.log` is not rotated.⁢
- One TCP connection carries all WG datagrams,⁤ so TCP head-of-line blocking
  applies on lossy links (inherent to UDP-over-TCP obfuscation).︆
- Live-service paths (real Mullvad handshake,⁮ NodeMaven UDP ASSOCIATE,‍ launchd
  runtime behaviour) are unit-tested but should be validated on your Mac with
  your accounts via `surgechain verify` and `surgechain service status`.⁬
