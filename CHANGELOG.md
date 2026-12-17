# Changelog — Rust port (`surgechain` 2.0.0) vs `legacy/surgechain.py` (1.0.0)

Every deliberate modification relative to the Python implementation. Audit IDs
refer to `HANDOFF/AUDIT.md`. Items are labelled **bugfix** (demonstrable defect
in the Python code), **improvement** (no demonstrable bug), or **semantic
change** (behaviour deliberately different, per the task's requirements).

## Security / credentials

- **bugfix A18 (partial):** credentials redacted from the 7 legacy sample/test
  files that contained them (usage example, README, state.json, Test.conf,
  test_config.py, test_proxy.py, test_cli.py). Substitutions are consistent and
  the legacy suites still pass. **Git history still contains the originals —
  the user must rotate the NodeMaven password and re-register the Mullvad
  device.** Redaction is not un-leaking.
- **improvement:** X25519 static secrets live in `x25519-dalek` types zeroed on
  drop (`zeroize`); the Python script kept key bytes in ordinary `bytes`.
- **improvement:** `Mullvad` has a hand-written `Debug` that redacts the account
  number and cached bearer token; NodeMaven error text is scrubbed of the
  password (`scrub`); HTTP errors carry the response body only, never request
  bodies/headers.
- **improvement:** SOCKS5/HTTP proxy credentials go through `basic_auth`, never
  into a URL that could surface in error text.

## WireGuard (`src/wg`, `src/crypto`)

- The Python cryptographic implementation was audited and found **correct**
  (RFC 7748 / RFC 8439 KATs, Noise IKpsk2 transcript, TAI64N, message sizes).
  It is replaced by maintained crates (`x25519-dalek`, `chacha20poly1305`,
  `blake2`) pinned against the same KATs and a full handshake reference vector
  regenerated from the Python code with deterministic TAI64N/keys.
- **improvement:** HMAC-BLAKE2s is hand-written (the `hmac` crate cannot drive
  `Blake2s256` — lazy buffer kind) and pinned by 4 CPython-generated KATs.
  16-byte keyed BLAKE2s uses `Blake2sMac<U16>` (not a truncated 32-byte hash).
- **improvement:** transport receive now has a 2048-bit sliding replay window
  and a strict `receiver == own sender index` check, on both initiator and
  responder. The Python receiver had **no replay protection at all** (it
  decrypted any counter). Send counters error at `u64::MAX` instead of risking
  nonce reuse. Sender index 0 is accepted (legal per the WireGuard spec).
- **bugfix A14:** the verify probe understands type-3 cookie replies and can
  retry with a valid mac2; Python ignored them and reported "no handshake
  response" exactly when the relay was under load.
- **improvement D11:** added a non-destructive TCP-only probe mode; the
  disruptive handshake probe remains the default (it reuses Surge's static key
  and forces a re-handshake — documented, unchanged semantics).
- **improvement:** X25519 DH rejects the all-zero shared secret (low-order
  peer key, RFC 7748 §6.1) explicitly.

## UDP-over-TCP shim (`src/tun`)

- Framing preserved exactly: u16 big-endian length prefix; session-index
  routing and 64/32 insertion-order peer eviction match Python.
- **improvement:** bounded channel with `try_send` — datagrams are dropped and
  counted under backpressure instead of growing memory; atomic stats
  (fixes the unsynchronised counters, D8).
- **improvement:** dedicated writer thread with a socket write timeout; a
  partial frame tears the connection down instead of desynchronising the
  stream. Reader per connection with read timeout + generation guard.
- **improvement:** reconnection runs in a supervisor off the packet path, with
  endpoint port rotation (443/80/5001) and 0.2→5 s backoff; idle close is lazy
  (redial on next packet).
- **semantic change:** zero-length frames are rejected and counted
  (`bad_frames`) but keep the connection; Python forwarded them.
- **improvement D7:** TCP keepalive idle set to 60 s via `socket2`; Python
  enabled `SO_KEEPALIVE` but left the OS default idle (≈2 h on macOS).
- Known limitation kept (D12): one TCP connection still carries all datagrams;
  head-of-line blocking is inherent to UDP-over-TCP and is documented, not
  "fixed". Relay dial remains IPv4-only (D14), as in Python.

## NodeMaven (`src/nodemaven`)

- **bugfix A9:** the base-username strip regex now removes **all 12** documented
  parameter markers (Python missed `-ttl-`, `-ipv4-`, `-speed-`, `-norotate-`,
  producing duplicated/conflicting parameters when pasting dashboard strings).
- **semantic change:** input validation added where Python had none — SID must
  be 13 chars, country must resolve to ISO-2, base username must be non-empty.
- **bugfix A3 (class):** the hand-written SOCKS5/HTTP client (which discarded
  pipelined bytes after the CONNECT reply) is replaced by reqwest's maintained
  implementation.
- **improvement:** SOCKS5 uses `socks5h` — the hostname is resolved by the
  proxy (matches Python's ATYP=domain) so no local DNS leak is introduced.
- Username grammar, ordering, TTL rendering (`500` → `8m20s`) and the country
  table (205 entries, generated from the Python dict) are preserved verbatim.

## Mullvad API (`src/mullvad`, `src/net`)

- **bugfix A15:** `me()` propagates HTTP/auth errors. Python returned `{}` on
  any HTTPError, hiding revoked accounts and basing eviction decisions on a
  wrong slot count. The limit falls back to 5 only when the *field* is absent.
- **semantic change A7/A8:** device eviction is **never automatic**. Python
  defaulted `--yes` to true and deleted the *newest* device without asking.
  Now: a full account produces an actionable error listing all devices;
  deletion requires an explicit target (`--evict <id-or-name>`) **and** explicit
  confirmation (`--yes`); `--reuse-device <name>` rotates a key without
  consuming a slot. No "newest"/"oldest" heuristic exists.
- **bugfix A16:** a 400/409/429 on create propagates with guidance; Python
  responded by evicting one more device ("whatever it is") and retrying,
  potentially destroying a device and still failing. Nothing is deleted
  behind the user's back, and the fresh keypair is never silently discarded
  after a deletion.
- **bugfix A13:** library code returns `Result`; `die()`/`SystemExit` no longer
  escapes from API/relay/state functions. Only `main` maps errors to exit codes.
- **improvement A12:** reqwest parses status lines; every non-2xx response is a
  typed `Error::Http { status, url, body }` (body truncated to 400 chars like
  Python). Redirects are not followed (Python did not follow them either).
- **semantic change:** account numbers are whitespace-stripped (as Python) and
  must then be all digits; public keys must be base64 of 32 bytes; device ids
  are percent-encoded into URL path segments (Python interpolated raw).
- Endpoints, request bodies (`hijack_dns: false`), token caching and the
  `Authorization: Bearer` flow are unchanged (endpoints live-verified
  2026-12-18, HANDOFF/SOURCES.md).
- **improvement:** shared reqwest client factory (`src/net`): rustls TLS,
  30 s default timeout, `surgechain/{VERSION}` User-Agent, connection pooling
  instead of `Connection: close`. Scheme-less `--api-proxy` still defaults to
  `http://` with Python's default ports (8080 HTTP / 1080 SOCKS); `socks5` is
  upgraded to `socks5h` (remote DNS, as Python's ATYP=domain).
- **semantic change (minor):** the NodeMaven check now also sends the
  `surgechain/{VERSION}` User-Agent (Python sent it only on `http_json`).

## Dependencies

- Removed vs Run-1 scaffold: `hmac`, `anyhow` (unused).
- Added: `socket2` (keepalive tuning; already in the lockfile via reqwest),
  `unicode-normalization` (slug/NFKD parity with Python).
- reqwest (blocking, rustls, socks, json) replaces the hand-written
  HTTP/1.1 + CONNECT + SOCKS5 + TLS stack; maintained crypto crates replace
  hand-written primitives (see above).

## Not yet ported (pending slices — do not assume these work)

- Surge profile **merge** inside managed-block markers (A1/A2/E3/E4), atomic
  0600 state writes (A5/C-class), CLI wiring, LaunchAgent management
  (A6/D15: `bootout`/`bootstrap`, `ProcessType=Background`), README/FINAL audit.
ded: `socket2` (keepalive tuning; already in the lockfile via reqwest),
  `unicode-normalization` (slug/NFKD parity with Python).
- reqwest (blocking, rustls, socks, json) replaces the hand-written
  HTTP/1.1 + CONNECT + SOCKS5 + TLS stack; maintained crypto crates replace
  hand-written primitives (see above).

## Not yet ported (pending slices — do not assume these work)

- Relay selection (`pick_relay`) — in progress.
- Surge profile **merge** inside managed-block markers (A1/A2/E3/E4), atomic
  0600 state writes (A5/C-class), CLI wiring, LaunchAgent management
  (A6/D15: `bootout`/`bootstrap`, `ProcessType=Background`), README/FINAL audit.
