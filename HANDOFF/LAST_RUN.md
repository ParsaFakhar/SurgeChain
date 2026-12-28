the last time we were having trouble to reach api.mullvad.net, it might be related to DNS resolver on macos,
specifically [!   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
]

my country/ISP/Network is hostile to VPN use, it might be a good idea to add some log debug into this project so maybe we can pin point what went wrong, this is a weird thing as in one session in the past this used to work, i remember we could sucessfully log in at least, now it's not even that happening

the credentials are fake, so don't worry, it is automatically replaced with mock data during push.

----------

i ran the the terminal command and here is the result, still the same old issue:

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-28T19:14:50Z
➜  SurgeChain git:(main) pwd
/Users/ZuanZuan/Documents/SurgeChain
➜  SurgeChain git:(main) cargo build --release
./target/release/surgechain install  # copies atomically, fixes PATH, repoints the agent
source ~/.zshrc                      # new terminals do this for you
surgechain --version                 # surgechain 2.3.0

surgechain doctor --network          # read the final "verdict:" line (RUNBOOK §10e table)

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify
   Compiling proc-macro2 v1.0.107
   Compiling unicode-ident v1.0.27
   Compiling quote v1.0.47
   Compiling libc v0.2.191
   Compiling cfg-if v1.0.5
   Compiling stable_deref_trait v1.2.1
   Compiling version_check v0.9.5
   Compiling typenum v1.20.1
   Compiling bytes v1.12.2
   Compiling subtle v2.6.1
   Compiling pin-project-lite v0.2.19
   Compiling futures-core v0.3.34
   Compiling shlex v2.0.1
   Compiling find-msvc-tools v0.1.18
   Compiling itoa v1.0.19
   Compiling litemap v0.8.3
   Compiling generic-array v0.14.7
   Compiling cc v1.14.0
   Compiling smallvec v1.16.6
   Compiling utf_types v1.0.0
   Compiling writeable v0.6.4
   Compiling icu_properties_data v2.4.0
   Compiling icu_normalizer_data v2.4.0
   Compiling utf8_iter v1.1.0
   Compiling http v1.6.0
   Compiling percent-encoding v2.3.2
   Compiling futures-sink v0.3.34
   Compiling memchr v2.8.4
   Compiling slab v0.4.12
   Compiling futures-io v0.3.34
   Compiling futures-task v0.3.34
   Compiling httparse v1.10.1
   Compiling serde_core v1.0.230
   Compiling untrusted v0.9.0
   Compiling bitflags v2.13.2
   Compiling sync_wrapper v1.0.3
   Compiling futures-util v0.3.34
   Compiling rustix v1.1.6
   Compiling rustls v0.23.49
   Compiling semver v1.0.28
   Compiling try-lock v0.2.5
   Compiling syn v3.0.10
   Compiling getrandom v0.2.17
   Compiling syn v2.0.119
   Compiling mio v1.2.6
   Compiling socket2 v0.6.7
   Compiling rand_core v0.6.4
   Compiling http-body v1.1.0
   Compiling tower-service v0.3.3
   Compiling crypto-common v0.1.7
   Compiling rustc_version v0.4.1
   Compiling errno v0.3.15
   Compiling want v0.3.2
   Compiling tokio v1.54.2
   Compiling ring v0.17.14
   Compiling form_urlencoded v1.2.3
   Compiling autocfg v1.5.2
   Compiling tracing-core v0.1.37
   Compiling utf8parse v0.2.2
   Compiling zmij v1.0.23
   Compiling once_cell v1.21.4
   Compiling atomic-waker v1.1.2
   Compiling serde v1.0.230
   Compiling tracing v0.1.45
   Compiling num-traits v0.2.19
   Compiling anstyle-parse v1.0.1
   Compiling curve25519-dalek v4.1.3
   Compiling inout v0.1.4
   Compiling futures-channel v0.3.34
   Compiling anstyle v1.0.15
   Compiling anstyle-query v1.1.6
   Compiling colorchoice v1.0.6
   Compiling ipnet v2.12.3
   Compiling base64 v0.23.1
   Compiling is_terminal_polyfill v1.70.2
   Compiling serde_json v1.0.157
   Compiling tower-layer v0.3.3
   Compiling terminal_size v0.4.4
   Compiling anstream v1.0.1
   Compiling universal-hash v0.5.1
   Compiling block-buffer v0.10.4
   Compiling opaque-debug v0.3.1
   Compiling core-foundation-sys v0.8.7
   Compiling ryu v1.0.23
   Compiling strsim v0.11.1
   Compiling heck v0.5.0
   Compiling clap_lex v1.1.2
   Compiling synstructure v0.14.0
   Compiling thiserror v2.0.21
   Compiling iana-time-zone v0.1.65
   Compiling clap_builder v4.6.10
   Compiling digest v0.10.7
   Compiling poly1305 v0.8.0
   Compiling aead v0.5.2
   Compiling http-body-util v0.1.5
   Compiling base64 v0.22.1
   Compiling tinyvec v1.13.3
   Compiling log v0.4.35
   Compiling blake2 v0.10.6
   Compiling unicode-normalization v0.1.26
   Compiling chrono v0.4.46
   Compiling zerofrom-derive v0.1.8
   Compiling yoke-derive v0.8.4
   Compiling zeroize_derive v1.5.0
   Compiling zerovec-derive v0.11.7
   Compiling displaydoc v0.2.7
   Compiling hyper v1.13.1
   Compiling zeroize v1.9.2
   Compiling rustls-pki-types v1.16.0
   Compiling serde_derive v1.0.230
   Compiling cipher v0.4.4
   Compiling tower v0.5.3
   Compiling zerofrom v0.1.8
   Compiling webpki-roots v1.0.12
   Compiling yoke v0.8.4
   Compiling chacha20 v0.9.1
   Compiling zerovec v0.11.9
   Compiling zerotrie v0.2.5
   Compiling hyper-util v0.1.22
   Compiling clap_derive v4.6.9
   Compiling tinystr v0.8.5
   Compiling icu_locale_core v2.4.0
   Compiling potential_utf v0.1.6
   Compiling thiserror-impl v2.0.21
   Compiling x25519-dalek v2.0.1
   Compiling icu_collections v2.4.0
   Compiling chacha20poly1305 v0.10.1
   Compiling icu_provider v2.4.0
   Compiling clap v4.6.10
   Compiling icu_normalizer v2.4.0
   Compiling icu_properties v2.4.0
   Compiling serde_urlencoded v0.7.1
   Compiling rustls-webpki v0.103.17
   Compiling idna_adapter v1.2.2
   Compiling idna v1.1.0
   Compiling url v2.5.9
   Compiling tower-http v0.6.11
   Compiling tokio-rustls v0.26.6
   Compiling hyper-rustls v0.27.11
   Compiling reqwest v0.12.28
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 27.26s
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  ✓   copied to /Users/ZuanZuan/.local/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/.local/bin is already on PATH
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 65468), took 1.2 s to bind
  ✓   LaunchAgent now runs /Users/ZuanZuan/.local/bin/surgechain
  ✓   shim: udp/51820 listening (surgechai pid 65468)
  next:  surgechain verify
surgechain 2.3.0
▸ doctor --network: every route to api.mullvad.net
  config: nm-user ZuanZuan_gmail_com, location UK, isp bt
  resolvers: 1.1.1.2, 9.9.9.9
  DNS api.mullvad.net          ok       37 ms  10.10.34.36
  DNS gate.nodemaven.com       ok     1170 ms  135.148.49.152, 135.148.71.151
  TCP 1.1.1.1:443   ok       31 ms
  TCP 9.9.9.9:443   ok       97 ms
  Mullvad app: GUI not running (only the background daemon - normal after quitting)
  !   direct                     fail  75004 ms, request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  !   NodeMaven, base login      fail  90003 ms, request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): operation timed out
  ! reading https://api.mullvad.net/app/v1/relays timed out; retrying once
  !   NodeMaven, targeted login  fail 180411 ms, reading response from https://api.mullvad.net/app/v1/relays failed: error decoding response body: request or response body error: operation timed out

error:   verdict: no route to api.mullvad.net from this machine

  the Mullvad app itself is NOT running - only its background daemon
  is (it survives quitting the app and does not mean a tunnel is up).
  Start the app and connect it:
    1. start the Mullvad app and connect it
    2. rerun setup with --no-wg-check (its tunnel is in the probe's way)
    3. quit the app before you activate the profile in Surge
  or hand the API a proxy: --api-proxy http://127.0.0.1:6152 (Surge)
  (the API is only needed for a NEW device, `relay`, `devices`/`evict`;
   with a state.json already on disk, `surgechain verify` needs none of it)
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-6d82a497e9715-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  ✓   auth ok, exit 86.155.0.13 - GB England Margate - AS2856 British Telecommunications Limited
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)

  the Mullvad app itself is NOT running - only its background daemon
  is (it survives quitting the app and does not mean a tunnel is up).
  Start the app and connect it:
    1. start the Mullvad app and connect it
    2. rerun setup with --no-wg-check (its tunnel is in the probe's way)
    3. quit the app before you activate the profile in Surge
  or hand the API a proxy: --api-proxy http://127.0.0.1:6152 (Surge)
  (the API is only needed for a NEW device, `relay`, `devices`/`evict`;
   with a state.json already on disk, `surgechain verify` needs none of it)
  ✓   shim: udp/51820 listening (surgechai pid 65468)

  you do not need setup again on this Mac: state.json already holds
  device 'better diver' (10.156.23.20) on relay no-osl-wg-103 (141.98.253.165).
  the API is only needed to register a device, switch relay, or list/evict
  day to day:   surgechain service status · surgechain verify
error: the Mullvad API is unreachable directly and through NodeMaven (the NodeMaven pair is checked before this point, so a wrong password would have stopped setup already). `surgechain doctor --network` shows every route: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): operation timed out

  api.mullvad.net is unreachable from this network. If your ISP
  blocks it (common where VPNs are filtered), give it a path:

    --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'
        through the same NodeMaven proxy the chain uses; or
    --api-proxy http://127.0.0.1:6152
        through Surge's HTTP proxy, if Surge is running; or
    export SURGECHAIN_API_PROXY=...   # same value for every command

  `surgechain setup` already retries through NodeMaven by itself when
  --nm-user/--nm-pass are given and --api-proxy is not.
  ✓   shim: udp/51820 listening (surgechai pid 65468)
  ! the LaunchAgent runs a different build: /Users/ZuanZuan/.local/bin/surgechain
  this is the shim that `verify` is about to talk to; replace it with
  `surgechain doctor --fix` (or `--from target/release/surgechain`)
  [1/3] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
error: no handshake response (TCP path blocked, wrong port, or key not registered)
    is the shim running?  surgechain service start
    try another port:     surgechain relay --tcp-ports 80,443,5001
    is the Mullvad app connected? QUIT it: two WireGuard clients on one
    Mac fight over the default route and its kill switch can blackhole
    the shim's TCP connection to the relay.
  [3/3] NodeMaven credentials (direct, not through the tunnel)
  ✓ NodeMaven reachable, exit IP 95.147.31.16 — GB England London - AS2856 British Telecommunications Limited

  ➜  SurgeChain git:(main) surgechain service status   
state = running
program = /Users/ZuanZuan/.local/bin/surgechain
--state-dir
pid = 969
last exit code = (never exited)
state = active
state = active
job state = running
  ✓ shim: udp/51820 listening (surgechai pid 969)
  
END_TERMINAL_TRANSCRIPT


]