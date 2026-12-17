# LAST_RUN.md — Run 1 cut off by usage limit (not by a crash)

## 0. STATE.md IS STALE — read this first
STATE.md was written once at setup and never updated. Ignore its slice statuses.
Actual status at cutoff:
- Slice 1 (audit)      DONE  -> HANDOFF/AUDIT.md (156 lines, complete)
- Slice 2 (research)   DONE  -> HANDOFF/SOURCES.md (53 lines, complete)
- Slice 3 (scaffold)   DONE  (builds; but src/main.rs is still `println!("scaffold")`)
- Slice 4 (crypto)     DONE  (all KATs green)
- Slice 5 (WireGuard)  IN PROGRESS — 8 failing tests, see §3
- Slices 6-13          TODO, not started
Last `cargo test --lib`: **49 passed, 8 failed**. All 8 failures are in
`wg::handshake::tests`. Everything else (crypto, util, wg::message, wg::probe) passes.
NEXT ACTION = fix `src/wg/handshake.rs`, then continue slice 5 -> 6.

## 1. Environment does NOT survive — rebuild it before anything else
Verified working in Run 1, but it was installed inside the sandbox, not the repo:
- No cargo/rustc/curl/wget preinstalled. rustup-init was downloaded with
  `python3 -c "import urllib.request; urllib.request.urlretrieve(...)"`.
- `rustup-init -y --default-toolchain stable --profile minimal --no-modify-path`
  -> Rust 1.100.1 at `$HOME/.cargo/bin` (HOME was /tmp). NOT on default PATH:
  `export PATH="$HOME/.cargo/bin:$PATH"` in every shell call.
- rustup warned "no default linker". Fixed with
  `apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils`.
  (`apt-get install` fails before `apt-get update`.)
- crates.io reachable. Full dep set resolves; cold build ~80 s.
- `--profile minimal` means **no clippy, no rustfmt**. Either
  `rustup component add clippy rustfmt` or record the substitute command in
  HANDOFF/TEST_PLAN.md. Do not silently skip lint.
- python3 = /usr/bin/python3 (3.11), no `cryptography` module. node v20.20.2. No macOS.

## 2. Repo state (all uncommitted — upstream is still d8eecdf)
- Original Python moved to `legacy/` with `git mv`: surgechain.py, all six
  test_*.py, Test.conf, state.json, README.md. `__pycache__` deleted.
  Legacy suite still runs from there: 145 assertions, 0 failures.
- New: Cargo.toml (surgechain 2.0.0, edition 2021, lib + bin), src/, tests/fixtures/ (empty).
- Written and green: lib.rs, error.rs, log.rs, util/{fs,net,time}.rs,
  crypto/{hash,kdf,aead,x25519}.rs, wg/{tai64n,message}.rs, wg/probe.rs.
- Empty placeholders (`//! placeholder`): cli.rs, commands/mod.rs, mullvad/mod.rs,
  net/mod.rs, nodemaven.rs, relay.rs, service.rs, state.rs, surge/mod.rs, tun/mod.rs.
- Nothing has been committed. Do not assume a commit exists.

## 3. The two things I was debugging when cut off

### 3a. CONFIRMED: the Python reference vector is wrong, not the Rust code
`initiation_matches_the_python_reference_byte_for_byte` fails because the vector was
recorded with `sc.time.time = lambda: 1_700_000_000.123456789`. float64 rounds that to
1700000000.12345671653747559, so Python's `int((t-int(t))*1e9)` produced
**nanos = 123456716**, while the Rust test passes `tai64n_at(1_700_000_000, 123_456_789)`.
Divergence starts exactly inside the encrypted timestamp (offset 88) and propagates
into mac1 — consistent with the observed diff.
FIX: regenerate the vector with `sc.tai64n` monkeypatched to return a fixed 12 bytes
(no float involved), print the hex programmatically, and paste it as ONE string.
The expected hex in the test was hand-split across `concat!` lines — do not trust that
transcription. **Do not "fix" the Rust transcript to match the bad vector.**

### 3b. PROBABLE (my reading, not yet run): Responder uses the wrong DH
The other 7 failures all cascade from
`Responder::consume_initiation` -> `User("AEAD authentication failed")` opening
`encrypted_static`. mac1 passes, so the hash chain up to the ephemeral is fine.
In `consume_initiation` the first mix is written as:
    let dh1 = self.ephemeral.dh(&parsed.ephemeral)      // ee
but the initiator's first mix is DH(Epriv_i, Spub_r) (es), so the responder must use
    let dh1 = self.static_keypair.dh(&parsed.ephemeral) // se
Per the whitepaper the responder consumes with DH(Spriv_r, Epub_i) then
DH(Spriv_r, Spub_i). The second mix (`static_keypair.dh(&peer_static)`, ss) is already
correct, and the *response-creation* mixes (ee then es) are correct. Verify this one
line before touching anything else.

### 3c. Will surface immediately after 3b is fixed — fix it in the same pass
`Initiator` uses ONE field `highest_counter` for both the send counter and the receive
replay window. `seal_transport` increments it, so a later downlink packet with counter 0
is rejected as a replay. `handshake_completes_and_transport_keys_agree` (up then down)
will still fail. Split into `send_counter` and a separate recv replay window.
Also review: `open_transport`'s receiver check accepts `header.receiver == remote_index`
as well as `== self.sender`; only the latter is correct for downlink.
Also: `Responder::consume_initiation` rejects `sender == 0`, which is stricter than the
protocol (index 0 is legal). Decide deliberately.

## 4. Established — do NOT re-research or re-litigate (URLs already in SOURCES.md)
- **Mullvad API is NOT broken.** Live-probed 2026-12-18: /auth/v1/token -> 400
  INVALID_ACCOUNT; /accounts/v1/devices, /accounts/v1/accounts/me, POST devices -> 401
  (routes exist); /app/v1/relays -> 200, 563 relays / 522 active / 93 locations, and
  every key pick_relay/cmd_locations/render_conf reads is present on every relay.
- tcp2udp ports 80/443/5001 still current (Mullvad's own restrictive-locations page).
  Framing = u16 big-endian length prefix (mullvad/udp-over-tcp README).
- **MTU 1280 is not a bug.** Surge documents mtu 576..1420, default 1280.
- `dns-server` inside `[WireGuard ...]` is what makes Surge treat the policy as a
  *general proxy policy* rather than peer-to-peer. Essential — keep it.
- `underlying-proxy` only affects transport to the peer endpoint and is unrelated to
  dns-server. The Python config correctly does NOT put it on the WireGuard policy.
- `block-quic=adaptive` and the socks5 line syntax are valid (Mac 6.11+ for adaptive).
- **10.64.0.1 is NOT a DNS leak.** The earlier research claim is unsupported by the code
  and the manual. Real, narrower issues: resolver path (Mullvad) != egress path
  (residential) so geo/CDN answers mismatch; hardcoded resolver fails closed with no
  diagnostic; `ipv6 = false` makes self-ip-v6 inert.
- NodeMaven username order, `-filter-medium-speed-fast` as a combined form,
  ttl 500 -> "8m20s", and 13-char SID all match official docs. The only real bug is the
  base-strip regex omitting `-ttl-`, `-ipv4-`, `-speed-`, `-norotate-`.
- **The Python crypto is correct.** RFC 7748 / RFC 8439 KATs pass; the Noise
  `kdf(c,Q,3)` is MixKeyAndHash, not an error. Do not invent defects here.

### Bugs actually reproduced by running code (strongest evidence in AUDIT.md)
- `write_conf` replaces the whole profile: a user policy `MyOwnProxy` was gone afterwards.
- `write_conf` widened an existing 0600 profile to **0644** — private key + proxy
  password readable by other local accounts.
- `_socks5_connect` discards the buffered `_Reader`: a fake proxy that coalesced the
  CONNECT reply with payload bytes delivered `b''` instead of `PAYLOAD-FIRST-BYTES`.
### Confirmed from source (not executed)
`--yes` has `default=True` -> silent device deletion; eviction picks the NEWEST device;
`cmd_relay` always resets tcp_ports because the argparse default is non-empty;
`save_state` is non-atomic and chmods after writing; `me()` swallows HTTPError.
### Probable, needs your Mac
`service stop` = `launchctl kill TERM` while `KeepAlive=true` -> launchd restarts it.

## 5. Crate-level facts established the hard way (don't retry these)
- `hmac::Hmac<Blake2s256>` **does not compile**: Blake2s256 is a Lazy buffer kind.
  HMAC-BLAKE2s is hand-written in crypto/hash.rs (FIPS-198, 64-byte block) and pinned
  by 4 CPython-derived KATs. The `hmac` dependency in Cargo.toml is now UNUSED — remove
  it or justify it. `anyhow` is also not used yet.
- A 16-byte keyed BLAKE2s is NOT a truncated 32-byte one (digest length is in the
  parameter block). Use `Blake2sMac<U16>`; `Blake2s256` does not implement KeyInit,
  `Blake2sMac256` does.
- `Keypair` needs `Clone` (tests move it into Responder then read `.public()`).

## 6. Decisions already taken — do not undo without saying so
- reqwest (blocking + rustls-tls + socks) replaces the hand-written HTTP/SOCKS5 client;
  the over-read bug disappears by construction. SOCKS5 tests = fake local SOCKS5 server
  driven through reqwest with a plain-HTTP target.
- Device eviction: never automatic. Explicit `--yes` + explicit target only; prefer
  `--reuse-device`. This is a deliberate CLI semantic change -> must be in CHANGELOG.
- Surge profile updates become a **merge** with `# >>> surgechain managed block` markers,
  preserving unrelated lines byte-for-byte; `tun-excluded-routes` is merged, not replaced.
- Keep the Python state.json field names so an existing state file still loads.
- Probe: keep the disruptive handshake probe as the default (preserve semantics), add a
  non-disruptive TCP-only mode; cookie (type 3) support is already implemented.
- Shim redesign: bounded mpsc + try_send (drop on full — UDP semantics), dedicated writer
  thread with a write timeout, reconnect on a supervisor thread OFF the packet path,
  AtomicU64 stats, read timeout for shutdown, reject zero-length frames.
- `Responder` is currently `pub` in wg/mod.rs but is test-support only. Decide: feature-gate
  it or document it.

## 7. New demands / outstanding items
1. **SECURITY, still not done:** `legacy/state.json` and `legacy/Test.conf` contain a
   real-looking NodeMaven password and a WireGuard private key, and this repo is public.
   Redact them in the tree (placeholders + a note in CHANGELOG). Separately: rotate the
   NodeMaven password and delete/re-register the Mullvad device — a redaction does not
   un-leak what is already in git history.
2. **Mojibake sweep:** every non-ASCII character written via heredoc came out mangled
   (â / â / â¸ / Ï ...). It is in AUDIT.md, log.rs output strings, and comments. The
   tests pass because they are self-consistently mangled. Normalise to ASCII.
3. **HANDOFF/ location:** HANDOFF/ was created at the workspace root, but the git repo is
   `./project`. If only the pushed branch survives, HANDOFF/AUDIT.md and SOURCES.md are
   NOT in it. Confirm where you want them; if they must survive via git, they need to be
   inside `project/`.
4. HANDOFF/TEST_PLAN.md does not exist yet but AUDIT.md §8 references it. Create it:
   launchctl stop/start semantics, Surge profile load, live Mullvad handshake, device
   create/delete, NodeMaven auth + whether UDP ASSOCIATE works at all.
5. Untested and must stay labelled untested: `hijack_dns` field acceptance,
   NodeMaven SOCKS5 UDP ASSOCIATE, everything macOS.