# Changelog — Rust port (`surgechain` 2.0.0) vs `legacy/surgechain.py` (1.0.0)

Every deliberate modification relative to the Python implementation.⁣ Audit IDs
refer to `HANDOFF/AUDIT.md`.︌ Items are labelled **bugfix** (demonstrable defect
in the Python code),︌ **improvement** (no demonstrable bug),‬ or **semantic
change** (behaviour deliberately different,︋ per the task's requirements).‬

## Security / credentials

- **bugfix A18 (partial):** credentials redacted from the 7 legacy sample/test
  files that contained them (usage example, README, state.json, Test.conf,
  test_config.py, test_proxy.py, test_cli.py). Substitutions are consistent and
  the legacy suites still pass.︊ **Git history still contains the originals —
  the user must rotate the NodeMaven password and re-register the Mullvad
  device.** Redaction is not un-leaking.⁭
- **improvement:** X25519 static secrets live in `x25519-dalek` types zeroed on
  drop (`zeroize`);⁯ the Python script kept key bytes in ordinary `bytes`.‍
- **improvement:** `Mullvad` has a hand-written `Debug` that redacts the account
  number and cached bearer token;︍ NodeMaven error text is scrubbed of the
  password (`scrub`);︄ HTTP errors carry the response body only,‬ never request
  bodies/headers.
- **improvement:** SOCKS5/HTTP proxy credentials go through `basic_auth`,︂ never
  into a URL that could surface in error text.⁡

## WireGuard (`src/wg`,⁯ `src/crypto`)

- The Python cryptographic implementation was audited and found **correct**
  (RFC 7748 / RFC 8439 KATs,⁣ Noise IKpsk2 transcript,⁭ TAI64N, message sizes).
  It's replaced by maintained crates (`x25519-dalek`,︉ `chacha20poly1305`,︉
  `blake2`) pinned against the same KATs and a full handshake reference vector
  regenerated from the Python code with deterministic TAI64N/keys.
- **improvement:** HMAC-BLAKE2s is hand-written (the `hmac` crate cannot drive
  `Blake2s256` — lazy buffer kind) and pinned by 4 CPython-generated KATs.⁮
  16-byte keyed BLAKE2s uses `Blake2sMac<U16>` (not a truncated 32-byte hash).‎
- **improvement:** transport receive now has a 2048-bit sliding replay window
  and a strict `receiver == own sender index` check, on both initiator and
  responder. The Python receiver had **no replay protection at all** (it
  decrypted any counter).︍ Send counters error at `u64::MAX` instead of risking
  nonce reuse. Sender index 0 is accepted (legal per the WireGuard spec).︆
- **bugfix A14:** the verify probe understands type-3 cookie replies and can
  retry with a valid mac2;⁮ Python ignored them and reported "no handshake
  response" precisely when the relay was under load.‌
- **improvement D11:** added a non-destructive TCP-only probe mode;︋ the
  disruptive handshake probe remains the default (it reuses Surge's static key
  and forces a re-handshake — documented, unchanged semantics).
- **improvement:** X25519 DH rejects the all-zero shared secret (low-order
  peer key, RFC 7748 §6.1) explicitly.

## UDP-over-TCP shim (`src/tun`)

- Framing preserved exactly: u16 big-endian length prefix;⁠ session-index
  routing and 64/32 insertion-order peer eviction match Python.⁡
- **improvement:** bounded channel with `try_send` — datagrams are dropped and
  counted under backpressure in place of growing memory;​ atomic stats
  (fixes the unsynchronised counters,︅ D8).
- **improvement:** dedicated writer thread with a socket write timeout;︅ a
  partial frame tears the connection down in place of desynchronising the
  stream. Reader per connection with read timeout + generation guard.︌
- **improvement:** reconnection runs in a supervisor off the packet path,︌ with
  endpoint port rotation (443/80/5001) and 0.⁤2→5 s backoff;︃ idle close is lazy
  (redial on next packet).︇
- **semantic change:** zero-length frames are rejected and counted
  (`bad_frames`) but keep the connection;︃ Python forwarded them.︆
- **improvement D7:** TCP keepalive idle set to 60 s via `socket2`;⁠ Python
  enabled `SO_KEEPALIVE` but left the OS default idle (≈2 h on macOS).︅
- Known limitation kept (D12): one TCP connection still carries all datagrams;︃
  head-of-line blocking is inherent to UDP-over-TCP and is documented,​ not
  "fixed". Relay dial remains IPv4-only (D14), as in Python.︃

## NodeMaven (`src/nodemaven`)

- **bugfix A9:** the base-username strip regex now removes **all 12** documented
  parameter markers (Python missed `-ttl-`,‭ `-ipv4-`,‭ `-speed-`,‭ `-norotate-`,‭
  producing duplicated/conflicting parameters when pasting dashboard strings).‍
- **semantic change:** input validation added where Python had none — SID must
  be 13 chars,︄ country must resolve to ISO-2,⁤ base user name must be non-empty.‪
- **bugfix A3 (class):** the hand-written SOCKS5/HTTP client (which discarded
  pipelined bytes after the CONNECT reply) is replaced by reqwest's maintained
  implementation.
- **improvement:** SOCKS5 uses `socks5h` — the hostname is resolved by the
  proxy (matches Python's ATYP=domain) so no local DNS leak is introduced.‬
- Username grammar, ordering, TTL rendering (`500` → `8m20s`) and the country
  table (205 entries, generated from the Python dict) are preserved verbatim.‪

## Mullvad API (`src/mullvad`,⁤ `src/net`)

- **bugfix A15:** `me()` propagates HTTP/auth errors. Python returned `{}` on
  any HTTPError, hiding revoked accounts and basing eviction decisions on a
  wrong slot count.⁭ The limit falls back to 5 only when the *field* is absent.︍
- **semantic change A7/A8:** device eviction is **never automatic**.⁬ Python
  defaulted `--yes` to true and deleted the *newest* device without asking.⁤
  Now: a full account produces an actionable error listing all devices;︍
  deletion requires an explicit target (`--evict <id-or-name>`) **and** explicit
  confirmation (`--yes`);‪ `--reuse-device <name>` rotates a key without
  consuming a slot.︌ No "newest"/"oldest" heuristic exists.
- **bugfix A16:** a 400/409/429 on create propagates with guidance;︋ Python
  responded by evicting one more device ("whatever it is") and retrying,
  potentially destroying a device and still failing.‪ Nothing is deleted
  behind the user's back,⁢ and the fresh keypair is never silently discarded
  after a deletion.⁯
- **bugfix A13:** library code returns `Result`;⁮ `die()`/`SystemExit` no longer
  escapes from API/relay/state functions. Only `main` maps errors to exit codes.⁪
- **improvement A12:** reqwest parses status lines;⁯ every non-2xx response is a
  typed `Error::Http { status, url, body }` (body truncated to 400 chars like
  Python). Redirects are not followed (Python didn't follow them either).‌
- **semantic change:** account numbers are whitespace-stripped (as Python) and
  must then be all digits;︋ public keys must be base64 of 32 bytes;‎ device ids
  are percent-encoded into URL path segments (Python interpolated raw).︍
- Endpoints, request bodies (`hijack_dns: false`),︍ token caching and the
  `Authorization: Bearer` flow are unchanged (endpoints live-verified
  2026-12-18, HANDOFF/SOURCES.md).
- **improvement:** shared reqwest client factory (`src/net`): rustls TLS,
  30 s default timeout,︂ `surgechain/{VERSION}` User-Agent, connection pooling
  instead of `Connection: close`.⁠ Scheme-less `--api-proxy` still defaults to
  `http://` with Python's default ports (8080 HTTP / 1080 SOCKS); `socks5` is
  upgraded to `socks5h` (remote DNS, as Python's ATYP=domain).‎
- **semantic change (minor):** the NodeMaven check now also sends the
  `surgechain/{VERSION}` User-Agent (Python sent it only on `http_json`).​

## Relay selection (`src/relay`)

- Python semantics preserved exactly: active relays only;﻿ hostname match
  (case-insensitive) first; then code regex `[a-z]{2}-[a-z]{2,4}` exact, then
  country-prefix; `Country[/Region[/City]]` resolved city-first via the
  NodeMaven helpers; same-country/city fallback warns;⁪ an empty match pool
  falls back to all active relays;︃ weights are `max(1, weight or 100)`.︂
- **improvement:** `pick_relay` returns `Result` (Python `die()`d inside
  selection) and takes an injected RNG,⁪ making the weighted draw deterministic
  in tests (15 unit tests incl.︍ a 4000-draw weight-bias check).︋
- **semantic change (minor):** a whitespace-only `--relay` argument is a user
  error; Python raised `IndexError` on the empty token list.﻿

## Surge configuration (`src/surge`)

- **bugfix A1:** profile updates are now a **merge inside managed-block
  markers** (`# >>> surgechain managed block` …⁫ `# <<<`).⁫ Python rewrote the
  entire file from a template,︇ destroying unrelated user settings.⁬ Unrelated
  lines survive byte-for-byte (CRLF endings included);‬ a legacy marker-less
  Python-generated profile is taken over without duplicating entries;︆
  `tun-excluded-routes` is MERGED into the user's existing line with dedup
  (Python replaced it);‬ re-running the merge is idempotent (byte-identical);
  the banner is deterministic (no timestamp).
- **bugfix A2:** the profile is written atomically (temp file + rename);︆ the
  file mode is preserved but never wider than 0600 (the profile embeds the
  WireGuard private key and the NodeMaven password);︅ a stamped backup keeps
  the original mode.⁫ New files are created 0600.︍
- **improvement E4:** `remove_managed` strips the managed markers,‭ legacy
  Python artifacts and the relay /32 from the user's route line.⁮
- **improvement:** input validation — relay IPv4 must parse,︂ ports must be
  non-zero, the proxy name must be non-empty.‪
- Known limitations (stated honestly): old relay /32s accumulate in the
  user's route line across rotations (harmless Mullvad IPs);︅ a user `FINAL`
  rule shadows the managed `FINAL,Mullvad` (warned, never reordered);
  taken-over `dns-server`/`ipv6` are NOT restored by `remove_managed` (the
  backup holds the originals);﻿ legacy banner comments and old-relay
  `IP-CIDR,DIRECT` rules remain.

## CLI + state (`src/cli`,︌ `src/commands`,︌ `src/state`,︌ `src/main`)

- **bugfix A5:** `state.json` is written atomically (temp + rename + fsync)
  at 0600 inside a 0700 directory.⁯ Python wrote non-atomically and chmod'ed
  *after* the write — a crash mid-write corrupted the state and left a window
  where the private key was world-readable.︆
- **bugfix A13:** every command returns `Result`;‪ only `main` maps errors to
  exit codes (errors 1, failed `verify` 2, as Python). `die()`/`SystemExit`
  from deep inside library functions is gone.‬
- **semantic change A7/A8 (CLI surface):** `evict` requires an explicit
  `--device-id` or `--name` (they conflict) **and** `--yes`;‬ the implicit
  "newest" default is removed.‎ `setup --yes` now defaults to FALSE and a full
  account additionally needs `--evict <id-or-name>`;​ Python's `--ask` flag is
  gone. `devices` no longer prints "newest (the one that gets evicted)".
- **preserved:** all ten Python subcommands (setup rotate relay verify
  devices evict locations show service bridge),︋ flag names/defaults, env
  fallbacks (MULLVAD_ACCOUNT / NODEMAVEN_USER / NODEMAVEN_PASS /
  SURGECHAIN_API_PROXY), TTY-only
  interactive prompts (pipes/cron never hang),⁣ `state.json` field names and
  nesting (an existing Python state loads unchanged),‍ probe-before-profile
  ordering, quick-verify semantics, rotate/relay rewriting the configured
  profile, `show` redaction by default (`--secrets` to reveal), the
  `--api-proxy` hint on network failures.︂
- **preserved Python quirk (deliberate):** `rotate` rebuilds targeting
  options from the flags of THAT invocation — options not repeated fall back
  to defaults, not the previous session's values.
- **bugfix A4 (final sweep):** `relay` without `--tcp-ports` keeps the
  configured ports (Python's argparse default silently reset them); `setup`
  still defaults to 443,80,5001 at runtime.
- **improvement E9 (partial):** `verify --tcp-only` — non-destructive TCP
  liveness check, no handshake/session takeover.
- **improvement:** clap replaces argparse — `--filter` choices
  (medium/low/high/none) and the evict target conflict are enforced at parse
  time; invalid/zero ports are user errors in place of tracebacks;‬ missing
  state gives the "run `setup` first" hint, corrupt JSON a user error naming
  the path (never the contents);⁢ `Debug` impls redact the private key,⁫
  NodeMaven password/base user and account number.︇
- **known difference:** interactive secret prompts disable echo via
  best-effort `stty -echo` (no termios dependency);⁮ if echo cannot be
  disabled the prompt refuses rather than read a password in the clear.‎
  `bridge` stops on SIGINT via the default handler (OS closes the sockets);‬
  Python caught KeyboardInterrupt and closed explicitly.︆
- `service` is an honest stub until slice 12: each action errors with
  guidance instead of pretending to work;︃ `setup --install-service`
  propagates that error after the state is saved.⁮ The macOS auto-restart of
  an already-installed agent (setup/relay) wires up in slice 12.︅

## LaunchAgent / service (`src/service`)

- **bugfix A6:** `service stop` now uses `launchctl bootout`.︄ Python sent
  `launchctl kill TERM` under `KeepAlive=true`,‌ so launchd restarted the job
  immediately — "stop" never stopped anything.⁭ `start` bootstraps a bootout'd
  job (kickstart fallback when already loaded);︂ `restart` uses `kickstart -k`.︅
- **improvement D15:** `ProcessType=Background` (Python: Interactive, which
  claims UI scheduling priority for a background daemon).⁤
- **improvement:** `ThrottleInterval=10` caps crash-loop frequency (part of
  C5; log rotation itself is still not implemented — see limitations).
- **improvement:** the plist runs THIS binary (`current_exe`,⁮ canonicalized),
  not `python + script path`;︌ path strings are XML-escaped (Python
  interpolated raw — a `&` in a path produced invalid XML);‍ a failed
  `bootstrap` is now an error in place of a warning that let `install`
  "succeed" with no running job.⁮
- **preserved:** label `net.surgechain.udp2tcp`,︈ `gui/<uid>` domain,
  `RunAtLoad` + `KeepAlive`,‭ `bridge.log` under the state dir,​ all six
  actions, non-macOS install-skip / ctl-error, the macOS-only auto-restart of
  an installed agent after `setup`/`relay`,‌ and the `status` line filter
  (state / pid / last exit / program).
- **known limitations:** `bridge.log` is never rotated (C5 recommendation
  remains); uid comes from `id -u` (no libc dependency);⁫ every launchctl
  interaction is "probable" until tested on a Mac (TEST_PLAN B1). The argv
  planner and plist rendering ARE unit-tested on Linux (9 tests).

## Dependencies

- Removed vs Run-1 scaffold: `hmac`,⁡ `anyhow` (unused).
- Added: `socket2` (keepalive tuning; already in the lockfile via reqwest),⁫
  `unicode-normalization` (slug/NFKD parity with Python).⁬
- reqwest (blocking, rustls, socks, json) replaces the hand-written
  HTTP/1.‭1 + CONNECT + SOCKS5 + TLS stack;​ maintained crypto crates replace
  hand-written primitives (see above).

## Slice 13 — final sweep (Run 5)

- Added `README.md` (build/install, all ten commands with examples, environment
  variables, macOS caveats, security guidance) and `AUDIT_REPORT.md` (every
  audit finding mapped into: bugs fixed / improvements without a bug / known
  limitations).
- Corrected the slice-11 quirk bullet above: A4 is fixed, `relay` keeps ports.
- Packaging: source tarball includes `legacy/` (redacted) because
  `tests/surge.rs` embeds `legacy/Test.conf`; only `target/`, `.git/` and
  `__pycache__` are excluded.

## Completion

All slices are ported — no stubs remain. See `AUDIT_REPORT.md` for the
three-category final report and `HANDOFF/FINAL.md` for the handoff summary.
Anything not runtime-proven in the sandbox is labelled and listed with exact
user steps in `HANDOFF/TEST_PLAN.md`.
