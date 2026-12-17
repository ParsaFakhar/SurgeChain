# Project State

Run: 1

## Environment facts (verified this run)
- Rust: 1.100.1 via rustup, installed at ~/.cargo/bin (NOT on default PATH; export it).
- Linker: gcc 12 installed via apt-get. `rustc main.rs -o h` succeeds.
- crates.io reachable. python3 = /usr/bin/python3 (3.11).
- No macOS here: LaunchAgent/Surge-keychain behaviour is NOT runtime-testable.
- Repo cloned to ./project (upstream Python source, single commit d8eecdf).

## Slices

1. TODO  Audit Python source in depth; write HANDOFF/AUDIT.md (findings table with
         confirmed / probable / unverified labels + file:line refs).
2. TODO  Research current Mullvad API + Surge syntax + WireGuard spec details;
         record in HANDOFF/SOURCES.md. (Do not re-fetch recorded URLs.)
3. TODO  Scaffold Rust crate: Cargo.toml, module layout, error type, config/state
         model, atomic secure file I/O. Must build.
4. TODO  Crypto layer: X25519, ChaCha20-Poly1305, BLAKE2s, HKDF/Noise KDF with KATs.
5. TODO  WireGuard: message/packet formats, TAI64N, Noise IKpsk2 handshake state
         machine, transport encaps/decaps, cookie handling. Unit + KAT tests.
6. TODO  UDP-over-TCP shim: framing, partial I/O, reconnect, shutdown. Integration
         tests over loopback TCP.
7. TODO  SOCKS5 client (NodeMaven auth) + SOCKS5 test server in tests.
8. TODO  Mullvad API client: auth, devices (explicit-confirm eviction), relays.
         Response-parsing tests from recorded fixtures.
9. TODO  Relay selection + endpoint/ports logic.
10. TODO  Surge config generation/rewrite (idempotent, preserves user settings).
11. TODO  CLI wiring for all 8 subcommands; state persistence + permissions.
12. TODO  macOS LaunchAgent + service management (unit-tested plist generation only).
13. TODO  Full test sweep, clippy, README, CHANGELOG, audit report, HANDOFF/FINAL.md.

## NEXT ACTION
Slice 1: read project/surgechain.py in sections and write HANDOFF/AUDIT.md.
