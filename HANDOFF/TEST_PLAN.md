# TEST_PLAN — what runs here vs. what needs the user's Mac / live services

## A. Runs in this sandbox (Linux, no macOS, no Mullvad account, no NodeMaven account)
- `export PATH="$HOME/.cargo/bin:$PATH"` then, from project/:
  - `cargo test` (unit + integration)
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo fmt --check` (rustfmt installed via `rustup component add clippy rustfmt`;
    the minimal rustup profile does not ship them — this is the only deviation
    from a stock dev box, and it is an addition, not a config change).
- Legacy Python suite: `cd legacy && python3 -m unittest discover -p 'test_*.py'`
  (145 assertions expected; no `cryptography` module needed).
- Loopback integration tests: TCP framing, shim reconnect/shutdown, fake SOCKS5
  server driven through reqwest, Mullvad response parsing from recorded fixtures.

## B. Needs the user's Mac (cannot be runtime-tested here — label "probable" at best)
1. launchd stop/start semantics (AUDIT: `service stop` used `launchctl kill TERM`
   under KeepAlive=true, so launchd restarted the job).
   Steps: `surgechain service install && surgechain service start`, then
   `surgechain service stop; sleep 3; launchctl print gui/$UID/com.surgechain.bridge | head -20`.
   Send back: the `state =` line and whether a new PID appeared.
2. Surge profile load + merge preservation.
   Steps: back up the profile, run `surgechain setup ...`, then in Surge reload the
   profile. Send back: Surge's error banner if any, and `diff` of the profile
   before/after (check unrelated sections survived byte-for-byte).
3. `hijack_dns` field acceptance by the installed Surge version (UNVERIFIED).
   Steps: load the generated profile; send back any "unknown parameter" warning.
4. Keychain / file permission behaviour of the state file on APFS (0600 expected).
   Steps: `ls -l ~/.config/surgechain/state.json` (or the path setup prints).

## C. Needs live credentials (user runs; never put secrets in the repo)
1. Mullvad device create/list/delete with a real account number:
   `surgechain devices`, `surgechain setup --account <N> --reuse-device`,
   then explicit `surgechain devices remove <id> --yes`.
   Send back: command output with the account number redacted.
2. Live WireGuard handshake through tcp2udp (ports 80/443/5001):
   `surgechain verify --tcp-only` then `surgechain verify`.
   Send back: both outputs (they contain no secrets).
3. NodeMaven SOCKS5 auth + whether UDP ASSOCIATE works at all (UNVERIFIED):
   `surgechain bridge --check` (once implemented) or the verify output section
   for the SOCKS5 leg. Send back: the auth/UDP lines only.
4. End-to-end: Surge -> Mullvad WG -> NodeMaven residential egress; compare
   `curl https://am.i.mullvad.net/json` vs the residential exit IP.

## D. Security follow-up for the user (redaction does NOT un-leak git history)
- Rotate the NodeMaven password that was committed in legacy/state.json/Test.conf.
- Delete and re-register the Mullvad device whose private key was committed.
