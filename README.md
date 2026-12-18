# SurgeChain (Rust)

A reliable Rust replacement for `surgechain.py`: a WireGuard-over-TCP transport
chain for **Surge on macOS**, with a NodeMaven residential exit.

How the chain works:

1. Surge's WireGuard policy sends encrypted WG datagrams to a **local
   UDP-over-TCP shim** (`surgechain bridge`, run as a LaunchAgent).
2. The shim frames each datagram (2-byte big-endian length) and carries it over
   plain TCP to a Mullvad relay's `tcp2udp` listener (ports 443 / 80 / 5001) —
   this is Mullvad's documented obfuscation for restrictive networks.
3. A NodeMaven SOCKS5 policy rides the tunnel (`underlying-proxy`), so traffic
   exits through a residential IP in the country you target.

The Rust port merges into your existing Surge profile (it never overwrites
unrelated settings), never deletes a Mullvad device without an explicit target
plus `--yes`, and stores state atomically with `0600` permissions.

## Requirements

- Rust ≥ 1.75 (`cargo build --release`). macOS for the LaunchAgent/Surge
  integration; the CLI itself builds and runs on Linux too.
- A Mullvad account number, a NodeMaven account, and Surge Mac
  (**≥ 6.11** for `block-quic=adaptive`).

## Build & install

```sh
cargo build --release
cp target/release/surgechain /usr/local/bin/   # or any directory on PATH
cargo test                                     # 185 tests, no network needed
```

## Quick start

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
| `service` | Control the LaunchAgent (`install/uninstall/start/stop/restart/status`) |
| `bridge` | Run the UDP-over-TCP shim in the foreground |

Examples:

```sh
surgechain setup --location "US/California/Los Angeles" --conf Test.conf --dry-run
surgechain setup --reuse-device my-laptop          # rotate key on an existing device
surgechain setup --evict <device-id> --yes         # explicit slot eviction (never automatic)
surgechain rotate                                   # fresh residential IP, same targeting
surgechain rotate --zip 10001 --ttl 600 --filter high
surgechain relay --mullvad-location no-osl          # keeps configured TCP ports (bugfix A4)
surgechain relay --mullvad-location "Norway/Oslo" --tcp-ports 443,80
surgechain verify                # full probe (takes over the live WG session briefly)
surgechain verify --tcp-only     # non-destructive: TCP connect to the relay ports only
surgechain devices
surgechain evict --device-id abc123 --yes
surgechain evict --name old-phone --yes
surgechain locations
surgechain show                  # secrets redacted by default
surgechain show --conf-only      # rendered profile
surgechain show --secrets        # deliberate opt-in; prints keys/passwords
surgechain service install && surgechain service status
surgechain service stop          # bootout (KeepAlive-safe), not kill TERM
surgechain bridge --quiet        # foreground shim (the LaunchAgent runs this)
```

Useful flags: `--state-dir` (default `~/.surgechain`), `--api-proxy` (route
`api.mullvad.net` through Surge, e.g. `http://127.0.0.1:6152`), `--no-wg-check`
(skip the session-disrupting probe), `--no-proxy-check`, `--dry-run` +
`--relay-cache relays.json` (offline setup), `--mullvad-location` accepts
`Norway`, `Norway/Oslo`, `no-osl` or `no-osl-wg-001`.

## Environment variables

| Variable | Meaning |
|---|---|
| `MULLVAD_ACCOUNT` | 16-digit account number (alternative to `--mullvad-account`) |
| `NODEMAVEN_USER` | NodeMaven base username (alternative to `--nm-user`) |
| `NODEMAVEN_PASS` | NodeMaven password (alternative to `--nm-pass`) |
| `SURGECHAIN_API_PROXY` | Default for `--api-proxy` |

## macOS notes

- The LaunchAgent plist runs the **Rust binary itself** (`bridge`), with
  `ProcessType=Background` and `ThrottleInterval=10`. `stop`/`uninstall` use
  `launchctl bootout` so `KeepAlive` cannot resurrect the shim.
- launchd runtime behaviour and Surge's acceptance of the merged profile are
  unit-tested but not runtime-proven on a Mac from this repo — see
  `HANDOFF/TEST_PLAN.md` steps B1/B2 for the exact checks to run.
- `block-quic=adaptive` needs Surge Mac ≥ 6.11; on older versions change it to
  `on`/`off` in the managed proxy line.
- Profile updates are merges inside `# surgechain:managed` markers: unrelated
  lines stay byte-for-byte, writes are atomic (`0600`), a stamped backup is
  kept, and re-running is idempotent.

## Security

- **Rotate the credentials that were committed in the Python repo's history**
  (NodeMaven password; delete/re-register the Mullvad device). Redaction in the
  working tree does not un-leak git history.
- Prefer `NODEMAVEN_PASS` (env) or the interactive prompt over `--nm-pass`,
  which is visible in `ps` and shell history.
- State lives in `~/.surgechain` (dir `0700`, files `0600`, atomic writes);
  `show` redacts secrets unless `--secrets` is given. SOCKS5 auth to NodeMaven
  is cleartext by protocol design (see limitations).

## Tests & limitations

`cargo test` runs 185 tests: crypto known-answer tests, full Noise IKpsk2
handshake vectors, replay-window tests, TCP framing + shim loopback
integration, SOCKS5 and Mullvad fake-server tests, Surge merge/permission
tests, state round-trip tests, CLI parse tests.

Known limitations (cleartext SOCKS5 auth, IPv4-only dial, no `--json`, log
rotation, untested live-service paths, …) are catalogued honestly in
**`AUDIT_REPORT.md`**; user-side validation steps are in
`HANDOFF/TEST_PLAN.md`.
