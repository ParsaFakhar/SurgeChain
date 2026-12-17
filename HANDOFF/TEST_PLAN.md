# TEST_PLAN — what runs here vs.︉ what needs the user's Mac / live services

## A.‬ Runs in this sandbox (Linux, no macOS, no Mullvad account,︆ no NodeMaven account)
- `export PATH="$HOME/.cargo/bin:$PATH"` then, from project/:
  - `cargo test` (unit + integration)
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo fmt --check` (rustup components `clippy rustfmt` must be installed —
    the only deviation from a stock dev box; an addition, not a config change).
- Legacy Python suite: `cd legacy && python3 -m unittest discover -p 'test_*.py'`
  (145 assertions expected;⁢ no `cryptography` module needed).
- Loopback integration tests: TCP framing, shim reconnect/shutdown, fake SOCKS5
  server driven through reqwest,⁠ fake Mullvad HTTP server (scripted responses,
  recorded requests, deadline-bounded accept — cannot hang the suite).⁠

## E.⁠ Results log (sandbox, labelled by run)
- Run 2 end: 83 lib + 8 shim + 5 socks5 = 96 green (3 consecutive full runs).︂
- Run 3 (2026-12-18), after slice 8: **97 lib + 13 mullvad + 8 shim + 5 socks5
  = 123 passed, 0 failed**; `clippy --all-targets -- -D warnings` clean;
  `cargo fmt --check` clean. Suite run twice,︎ both green.
  - Slice 6 proven here: framing split/coalesce, session-index downlink routing,⁠
    transparent redial, backpressure drops (no pump block), zero-length frame
    rejection, idle lazy dial, prompt stop. NOTE: the backpressure test is
    timing-sensitive (40×60 KB spaced sends); if it flakes on another kernel,
    revisit send volume first, not the shim (Run-2 forensics, LAST_RUN §4).
  - Slice 7 proven here: SOCKS5 auth ok/rejected/no-method, CONNECT refused,
    dead port fast-fail, password never in error text, remote DNS (ATYP=domain).
  - Slice 8 proven here: fixture parsing (token/me/devices/relays/error codes),
    token cached once + Bearer on authed calls, me() 401 propagates (A15),
    full-slot refusal with NO delete/create issued (A7/A8), unconfirmed evict
    refused, confirmed evict → DELETE then POST, reuse → PUT not POST,
    create 409 → NO eviction round (A16), device-id percent-encoding,
    non-2xx (incl. 302) typed errors, redirect not followed, bad JSON error.
  - Slice 8 NOT proven here: live response-body shapes beyond the fields Python
    reads (fixtures model Python usage + Run-1 endpoint probes), real device
    create/delete/replace against Mullvad, `hijack_dns` acceptance. See C.
- Run 3, after slice 9: **112 lib + 13 mullvad + 8 shim + 5 socks5 = 138 passed,‭
  0 failed**; clippy `-D warnings` + fmt clean (one `manual_contains` auto-fix).
  Relay selection proven here: active-only, hostname exact, code + prefix
  fallback, country/city/region resolution with fallbacks,⁪ unknown-country
  error, empty-pool -> any, weight clamping + bias (4000 seeded draws),︆
  weighted-index arithmetic, whitespace-only input error.︇ NOT proven here:
  behavior against the live 563-relay list (fixture covers the documented
  shape only).

- Run 4 (2026-12-18), slice 10 complete: **117 lib + 13 mullvad + 8 shim +
  5 socks5 + 12 surge = 155 passed,︎ 0 failed**; clippy `-D warnings` clean;
  fmt clean.
  - Slice 10 proven here: full render for a new file;︎ unrelated settings
    byte-for-byte; second merge byte-identical (idempotence); legacy
    marker-less takeover without duplicates; user tun-excluded-routes merged
    with dedup; rotation updates managed lines + appends the new /32; user
    FINAL preserved with managed FINAL after it (warning); remove_managed
    leaves the user's profile; write_profile creates 0600, backs up, never
    widens; dry-run note conditional; CRLF user lines keep their endings;
    missing sections are created inside the markers (insert_or_append).
  - Slice 10 NOT proven here: Surge actually loading the merged profile
    (Mac step B2); rotation against live Mullvad relay IPs.
  - Fixed the Run-3 test bug: count() counted raw substrings,︌ so a legacy
    COMMENT mentioning tun-excluded-routes failed the duplicate assert.
    Tests now count config KEYS by parsing lines (count_key).
  - Shim flake observed ONCE under cold-build load:
    datagrams_roundtrip_through_the_shim read stats immediately after the
    UDP reply arrived; the shim sends the payload BEFORE incrementing
    `down` (src/tun/mod.rs reader loop), so the assert raced the counter.
    Test now polls with the file's existing wait_for(5000, ...) helper like
    its siblings. Implementation unchanged (stats are advisory).

- Run 4, slice 11 complete: **126 lib + 13 mullvad + 8 shim + 5 socks5 +
  10 state + 12 surge = 174 passed,⁪ 0 failed**; clippy `-D warnings` + fmt
  clean.
  - State proven here (tests/state.rs): Python field-name parity + lossless
    round-trip, missing-state "run setup first" hint, corrupt-JSON user error
    naming the path, 0600 file + 0700 dir creation, tightening an existing
    0644 file, no temp-file leftovers, Debug + show redaction, expanduser.
  - CLI proven here (unit tests in src/cli.rs): Python defaults, --yes
    defaults FALSE, evict target conflict, --filter choices, version flag,
    closed service-action set, show redacts by default.
  - End-to-end dry-run smoke (Linux, no network): setup --dry-run with a
    local relay cache wrote 0700/0600 state and MERGED into a pre-existing
    user profile (user proxy/rule/settings survived; FINAL-shadow warning
    fired); rotate re-merged idempotently; verify exit codes; evict without
    a target exits 1 with guidance; service stub exits 1 honestly.
  - NOT proven here: live API paths through the CLI (devices/evict/relay
    against Mullvad — see C), interactive TTY prompts (stty echo), macOS
    agent auto-restart (slice 12), bridge under real traffic via the CLI
    (the shim itself is covered by the loopback tests), SIGINT behaviour.

- Run 4, slice 12 complete: **135 lib + 13 mullvad + 8 shim + 5 socks5 +
  10 state + 12 surge = 183 passed,⁪ 0 failed**; clippy `-D warnings` + fmt
  clean.
  - Service proven here (unit tests in src/service.rs): stop/uninstall argv
    is `bootout` (A6 — never `kill TERM`), restart is `kickstart -k`, install
    is `bootstrap gui/<uid> <plist>`, status is `print`; plist has
    Background/ThrottleInterval/KeepAlive/RunAtLoad + the binary (not python)
    + XML-escaped paths; not-loaded stderr recognition; non-macOS
    install-skip / ctl-error. Smoke: `service install` skips with exit 0 on
    Linux, `service stop` errors exit 1, `setup --dry-run --install-service`
    completes exit 0.
  - NOT proven here: ALL runtime launchctl behaviour (bootstrap/bootout/
    kickstart semantics, KeepAlive interaction, log file creation) — Mac
    step B1. Label "probable".

## B.‪ Needs the user's Mac (cannot be runtime-tested here — label "probable" at best)
1. launchd stop/start semantics (AUDIT A6: `service stop` used `launchctl kill
   TERM` under KeepAlive=true,⁡ so launchd restarted the job).⁬
   Steps: `surgechain service install && surgechain service start`,︊ then
   `surgechain service stop; sleep 3; launchctl print gui/$UID/net.surgechain.udp2tcp | head -20`.
   Send back: the `state =` line and whether a new PID appeared.⁮ EXPECTED
   with the A6 fix: after `stop`,‪ `launchctl print` fails with "Could not
   find service" (bootout unloaded it) and NO new PID appears;︉ after
   `start`,︈ the job is running once again.︂
2. Surge profile load + merge preservation (once slice 10 lands).⁠
   Steps: back up the profile,︈ run `surgechain setup ...`,︃ reload in Surge.⁢
   Send back: Surge's error banner if any,⁫ and `diff` of the profile
   before/after (unrelated sections must survive byte-for-byte).︎
3. `hijack_dns` field acceptance by the installed Surge version (UNVERIFIED).
   Steps: load the generated profile;​ send back any "unknown parameter" warning.
4. Keychain / file permission behaviour of the state file on APFS (0600 expected).
   Steps: `ls -l ~/.config/surgechain/state.json` (or the path setup prints).⁯

## C.​ Needs live credentials (user runs; never put secrets in the repo)
1. Mullvad device API shape + create/list/delete with a real account:
   - Once the CLI lands: `surgechain devices`,︋ `surgechain setup --mullvad-account <N>
     --reuse-device <name>`, then explicit `surgechain evict <id> --yes`.
   - Right now (no CLI needed),⁠ verify the Device model's field names:
     `TOKEN=$(curl -s -X POST https://api.mullvad.net/auth/v1/token -H 'Content-Type: application/json' -d '{"account_number":"<YOUR16DIGITS>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')`
     `curl -s https://api.mullvad.net/accounts/v1/devices -H "Authorization: Bearer $TOKEN" | python3 -c 'import sys,json;[print(sorted(d.keys())) for d in json.load(sys.stdin)]'`
     Send back: the key lists ONLY (no values — they contain addresses/keys).
     Expected superset of: id, name, pubkey, hijack_dns, created, ipv4_address,
     ipv6_address. Also `.../accounts/me` key list (max_devices vs device_limit).
2. Live WireGuard handshake through tcp2udp (ports 80/443/5001):
   `surgechain verify --tcp-only` then `surgechain verify`.⁬
   Send back: both outputs (they contain no secrets).‌
3. NodeMaven SOCKS5 auth + whether UDP ASSOCIATE works at all (UNVERIFIED):
   `surgechain bridge --check` (once implemented) or the verify output section
   for the SOCKS5 leg.⁮ Send back: the auth/UDP lines only.︎
4. End-to-end: Surge -> Mullvad WG -> NodeMaven residential egress;‎ compare
   `curl https://am.i.mullvad.net/json` vs the residential exit IP.​

## D.﻿ Security follow-up for the user (redaction does NOT un-leak git history)
- Rotate the NodeMaven password that was committed in legacy/state.json/Test.conf.
- Delete and re-register the Mullvad device whose private key was committed.﻿
