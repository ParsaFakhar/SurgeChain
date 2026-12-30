
~/bin/surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

------

cd ~/Documents/SurgeChain
cargo build --release
cargo test --release                      # expect 377 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

surgechain --version                    # expect 2.3.0

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify          # [3/3] now rides Surge → Mullvad when Surge is up
surgechain doctor --network



i need two new things,
1: the thunderbird app needs to use the same residential ip, which means Surge needs to add it along side chrome
2:check whether there is any library that can fix the Linux/Android handshake leak, it needs to be the perfect macos as i literally am on a macos!, research this to make sure how to do it properly
3:we need an additional functionality, i want to give a format in the termianl or in surge, like this 

[gate.nodemaven.com:8080:ZuanZuan_gmail_com-country-gb-zip-DH4-sid-07bb3137f91a4-speed-fast-norotate-true:4Pc0HzLvwd]

notice the pattern has norotate, i need this since for logining into my account, i have to keep the same ip, this will be essenssial to my project, in the terminal, i really like to give a similar pattern as above, i give the full proxy and you use that proxy (with rotating ability in the termianl enabled, like if i type surge rotate, i get a new sid)

as you see this is 8080, meaning http method instead of socks, this is needed as multilogin anti-detect browser needs http method to work regarding certain functionality that i need, the test below seems to prove socks5 and http method work on the same ip, which is good

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-30T09:26:49Z
➜  ~ HOST="gate.nodemaven.com"
PUSER="ZuanZuan_gmail_com-country-us-region-california-sid-11104bd4ce0a4-filter-medium"
PPASS="4Pc0HzLvwd"
URL="https://api.ipify.org"

echo "== HTTP proxy (8080) =="
IP_HTTP=$(curl -sS --max-time 40 -x "http://$HOST:8080" -U "$PUSER:$PPASS" "$URL")
echo "exit IP: $IP_HTTP"

echo "== SOCKS5 proxy (1080) =="
IP_SOCKS=$(curl -sS --max-time 40 -x "socks5h://$HOST:1080" -U "$PUSER:$PPASS" "$URL")
echo "exit IP: $IP_SOCKS"

echo
if [ -n "$IP_HTTP" ] && [ "$IP_HTTP" = "$IP_SOCKS" ]; then
  echo "✅ SAME exit IP on both protocols"
else
  echo "❌ DIFFERENT IPs (or one request failed)"
fi
== HTTP proxy (8080) ==
exit IP: 47.157.209.140
== SOCKS5 proxy (1080) ==
exit IP: 47.157.209.140

✅ SAME exit IP on both protocols
➜  ~ curl -s --max-time 40 -x "http://$HOST:8080"        -U "$PUSER:$PPASS" "http://ip-api.com/json/?fields=query,country,regionName,city,isp"\; echo
curl -s --max-time 40 -x "socks5h://$HOST:1080"     -U "$PUSER:$PPASS" "http://ip-api.com/json/?fields=query,country,regionName,city,isp"\; echo
END_TERMINAL_TRANSCRIPT


], 

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-30T12:30:32Z
➜  SurgeChain git:(main) ✗ cd ~/Documents/SurgeChain
cargo build --release
cargo test --release                      # expect 377 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

surgechain --version                    # expect 2.3.0

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify          # [3/3] now rides Surge → Mullvad when Surge is up
surgechain doctor --network
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 18.57s
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 48.61s
     Running unittests src/lib.rs (target/release/deps/surgechain-d0b71006cd1b4193)

running 231 tests
test cli::tests::evict_target_flags_conflict ... ok
.
. # deleted the okay test myself
.
test net::tests::build_applies_connect_timeout_to_a_blackholed_ip ... ok

failures:

---- install::tests::first_on_path_picks_the_earliest_executable_copy stdout ----

thread 'install::tests::first_on_path_picks_the_earliest_executable_copy' (1745708) panicked at src/install.rs:421:9:
assertion `left == right` failed
  left: Some("/private/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpmY3bQ5/old/surgechain")
 right: Some("/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpmY3bQ5/old/surgechain")
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    install::tests::first_on_path_picks_the_earliest_executable_copy

test result: FAILED. 230 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.49s

error: test failed, to rerun pass `--lib`
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  plain `surgechain` currently runs /Users/ZuanZuan/bin/surgechain (earlier on PATH); installing there so the shell picks up this build
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 45766), took 1.2 s to bind
  ✓   LaunchAgent now runs /Users/ZuanZuan/bin/surgechain
  ✓   shim: udp/51820 listening (surgechai pid 45766)
  next:  surgechain verify
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 45766)
  ✓   deployment matches: the agent runs this build
surgechain 2.3.0
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-e7b058fe2e1e7-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓   auth ok, exit 86.149.212.72 - GB England Lewes - AS2856 British Telecommunications Limited
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  retrying the API through NodeMaven directly (bootstrap path: no usable Surge listener; it sees the hostname, not the TLS contents)
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  ✓   api.mullvad.net reachable through NodeMaven
▸ Mullvad: registering a dedicated WireGuard device
Mullvad device slots: 5/5
  ! all 5 Mullvad device slots are used; freeing the newest device not used here: 'firm buck' (b8912bfd-2fc7-49eb-8ba7-367b391eaa9b) — `--no-auto-evict` stops this
  ✓ registered device 'exotic elk' → 10.133.54.137/32
  relay: no-osl-wg-103 (141.98.253.165) · Norway/Oslo
  [Host] pin: gate.nodemaven.com = 51.81.116.177 (via NodeMaven)
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 46450)
  ✓   shim: udp/51820 listening (surgechai pid 46450)
▸ verifying (before the profile is written)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (262 ms)
▸ wrote /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf (backup: Test.conf.bak-20261230-155522)

────────────────────────────────────────────────────────────────────────
  Mullvad exit : no-osl-wg-103 → 10.133.54.137
  Transport    : UDP-over-TCP, relay TCP 443
  Shim         : udp://127.0.0.1:51820
  Residential  : UK → policy NodeMaven-GB
────────────────────────────────────────────────────────────────────────
  1. shim running?   surgechain service status
  2. Surge → Profile → reload the profile, then set it active
  3. Surge → Dashboard: 'Mullvad' should show a live WireGuard handshake
  4. open Chrome → https://ipinfo.io  (expect UK)

  new residential IP :  surgechain rotate
  new Mullvad relay  :  surgechain relay --mullvad-location 'Sweden/Gothenburg'
  full check         :  surgechain verify
  ✓   shim: udp/51820 listening (surgechai pid 46450)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (147 ms)
  ✓ [2/4] data plane: DNS through the tunnel answered 45.83.223.209
  [3/4] NodeMaven credentials (through Mullvad when Surge is up)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓ NodeMaven reachable, exit IP 86.149.212.72 — GB England Lewes - AS2856 British Telecommunications Limited
  [4/4] UDP relay (the WebRTC path): SOCKS5 UDP ASSOCIATE + DNS whoami
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
error: UDP relay: SOCKS5 exchange failed: Resource temporarily unavailable (os error 35) [Network]
    no TCP answer from the gateway: check this machine's network/firewall, or pass --no-udp-check to skip
▸ doctor --network: every route to api.mullvad.net
  config: nm-user ZuanZuan_gmail_com, location UK, isp bt
  resolvers: 1.1.1.2, 9.9.9.9
  DNS api.mullvad.net          ok        2 ms  10.10.34.36  !! RESERVED/PRIVATE — a hijacked answer, not the real host
  DNS gate.nodemaven.com       ok        2 ms  135.148.25.136, 51.81.116.179
  TCP 1.1.1.1:443   ok       24 ms
  TCP 9.9.9.9:443   ok     1088 ms
  Mullvad app: GUI not running (only the background daemon - normal after quitting)
  !   direct                     fail  10003 ms, probe https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  ✓   NodeMaven direct (bootstrap) ok     5114 ms, HTTP 206 (Range honored, 1 B)
  ✓   NodeMaven direct, targeted ok     2060 ms, HTTP 206 (Range honored, 1 B)

▸ deep probe: is the answer honest, and does the address open?
  system answer: 1 v4 (10.10.34.36) · no AAAA
error:   !! api.mullvad.net resolves to 10.10.34.36 — a private/reserved address; a public API name can never legitimately live there
error:   this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS), not a block: connecting there blackholes → os error 60
  next: check `grep -i mullvad /etc/hosts` and the router/ISP resolver; the NodeMaven
        route resolves remotely (socks5h), so it bypasses this hijack — `setup` retries through it
  !   trusted DoH (NodeMaven): 45.83.223.193 (TTL 60) — DIFFERENT from the system answer 10.10.34.36
  !   v4 10.10.34.36     system      TCP fail  5001 ms  connection timed out  HTTPS no answer — died in the connect phase after 10002 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: deadline has elapsed
  !   v4 45.83.223.193   DoH only    TCP ok    106 ms  HTTPS no answer — died in the connect phase after 193 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): Connection reset by peer (os error 54)
error:   verdict: POISONED DNS — the system answer is a private/reserved address (a hijack) and does not work; no trusted view is needed to see that
error:   the name is answered by someone else (poisoning or a stale cache); do not trust it
  next: give the API a path that resolves remotely — `setup` already retries
        through NodeMaven when --nm-user/--nm-pass are given, or pass
        --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'

  ✓   verdict: the API answers through 'NodeMaven direct (bootstrap)' - give setup that URL with --api-proxy
➜  SurgeChain git:(main) ✗ surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 46450
last exit code = (never exited)
state = active
state = active
  ✓ shim: udp/51820 listening (surgechai pid 46450)
➜  SurgeChain git:(main) ✗ surgechain doctor            # read-only: lists root-owned / stale artifacts
surgechain doctor --fix      # removes what a user may remove
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 46450)
  ✓   deployment matches: the agent runs this build
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 46450)
  ✓   deployment matches: the agent runs this build
➜  SurgeChain git:(main) ✗ surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 46450
last exit code = (never exited)
state = active
state = active
  ✓ shim: udp/51820 listening (surgechai pid 46450)
END_TERMINAL_TRANSCRIPT


]

mullvad didn't connect in surge at all, i ran it again:

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-30T12:57:14Z
➜  SurgeChain git:(main) cd ~/Documents/SurgeChain
cargo build --release
cargo test --release                      # expect 377 passed / 0 failed
./target/release/surgechain install       # stable copy + PATH + agent repoint
source ~/.zshrc
surgechain doctor                         # deployment self-check

surgechain --version                    # expect 2.3.0

surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Germany/Berlin' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify          # [3/3] now rides Surge → Mullvad when Surge is up
surgechain doctor --network
    Finished `release` profile [optimized] target(s) in 0.34s
    Finished `release` profile [optimized] target(s) in 0.22s
     Running unittests src/lib.rs (target/release/deps/surgechain-d0b71006cd1b4193)

running 231 tests
test cli::tests::show_defaults_redact ... ok
.
.
.
test net::tests::build_applies_connect_timeout_to_a_blackholed_ip ... ok

failures:

---- install::tests::first_on_path_picks_the_earliest_executable_copy stdout ----

thread 'install::tests::first_on_path_picks_the_earliest_executable_copy' (1772660) panicked at src/install.rs:421:9:
assertion `left == right` failed
  left: Some("/private/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpzFGaFr/old/surgechain")
 right: Some("/var/folders/gy/zh39kynn1mqgjmw27x3sc8fc0000gp/T/.tmpzFGaFr/old/surgechain")
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    install::tests::first_on_path_picks_the_earliest_executable_copy

test result: FAILED. 230 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.48s

error: test failed, to rerun pass `--lib`
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  plain `surgechain` currently runs /Users/ZuanZuan/bin/surgechain (earlier on PATH); installing there so the shell picks up this build
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 49394), took 1.2 s to bind
  ✓   LaunchAgent now runs /Users/ZuanZuan/bin/surgechain
  ✓   shim: udp/51820 listening (surgechai pid 49394)
  next:  surgechain verify
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 49394)
  ✓   deployment matches: the agent runs this build
surgechain 2.3.0
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-db1a738a4f741-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓   auth ok, exit 86.140.185.233 - GB England Bexley - AS2856 British Telecommunications Limited
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  retrying the API through NodeMaven directly (bootstrap path: no usable Surge listener; it sees the hostname, not the TLS contents)
  ! reading https://api.mullvad.net/app/v1/relays timed out; retrying once
  ✓   api.mullvad.net reachable through NodeMaven
▸ Mullvad: registering a dedicated WireGuard device
Mullvad device slots: 4/5
  ✓ registered device 'cool swan' → 10.163.212.243/32
  relay: de-ber-wg-102 (152.233.51.33) · Germany/Berlin
  [Host] pin: gate.nodemaven.com = 135.148.71.151, 135.148.49.152, 135.148.71.152, 135.148.25.136, 51.81.116.179 (via NodeMaven)
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 50161)
  ✓   shim: udp/51820 listening (surgechai pid 50161)
▸ verifying (before the profile is written)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (1184 ms)
▸ wrote /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf (backup: Test.conf.bak-20261230-162222)

────────────────────────────────────────────────────────────────────────
  Mullvad exit : de-ber-wg-102 → 10.163.212.243
  Transport    : UDP-over-TCP, relay TCP 443
  Shim         : udp://127.0.0.1:51820
  Residential  : UK → policy NodeMaven-GB
────────────────────────────────────────────────────────────────────────
  1. shim running?   surgechain service status
  2. Surge → Profile → reload the profile, then set it active
  3. Surge → Dashboard: 'Mullvad' should show a live WireGuard handshake
  4. open Chrome → https://ipinfo.io  (expect UK)

  new residential IP :  surgechain rotate
  new Mullvad relay  :  surgechain relay --mullvad-location 'Sweden/Gothenburg'
  full check         :  surgechain verify
  ✓   shim: udp/51820 listening (surgechai pid 50161)
  [1/4] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (136 ms)
  ✓ [2/4] data plane: DNS through the tunnel answered 45.83.223.209
  [3/4] NodeMaven credentials (through Mullvad when Surge is up)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓ NodeMaven reachable, exit IP 86.140.185.233 — GB England Bexley - AS2856 British Telecommunications Limited
  [4/4] UDP relay (the WebRTC path): SOCKS5 UDP ASSOCIATE + DNS whoami
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
  ✓ UDP relay works, exit IP 109.145.53.80 (UDP relay 135.148.71.151:40637, whoami exit 109.145.53.80)
  ! UDP exit 109.145.53.80 DIFFERS from the TCP exit 86.140.185.233: the residential UDP peer is not the TCP peer (sticky substitution or a separate UDP pool)
  route: direct to NodeMaven (bootstrap path — no usable Surge listener)
    UDP exit geo: 109.145.53.80 — GB England Basildon - AS2856 British Telecommunications Limited
▸ doctor --network: every route to api.mullvad.net
  config: nm-user ZuanZuan_gmail_com, location UK, isp bt
  resolvers: 1.1.1.2, 9.9.9.9
  DNS api.mullvad.net          ok        3 ms  10.10.34.36  !! RESERVED/PRIVATE — a hijacked answer, not the real host
  DNS gate.nodemaven.com       ok        3 ms  135.148.71.152, 51.81.116.179
  TCP 1.1.1.1:443   ok       25 ms
  TCP 9.9.9.9:443   ok      177 ms
  Mullvad app: GUI not running (only the background daemon - normal after quitting)
  !   direct                     fail  10003 ms, probe https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  ✓   NodeMaven direct (bootstrap) ok     3072 ms, HTTP 206 (Range honored, 1 B)
  ✓   NodeMaven direct, targeted ok     5474 ms, HTTP 206 (Range honored, 1 B)

▸ deep probe: is the answer honest, and does the address open?
  system answer: 1 v4 (10.10.34.36) · no AAAA
error:   !! api.mullvad.net resolves to 10.10.34.36 — a private/reserved address; a public API name can never legitimately live there
error:   this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS), not a block: connecting there blackholes → os error 60
  next: check `grep -i mullvad /etc/hosts` and the router/ISP resolver; the NodeMaven
        route resolves remotely (socks5h), so it bypasses this hijack — `setup` retries through it
  !   trusted DoH (NodeMaven): 45.83.223.193 (TTL 3) — DIFFERENT from the system answer 10.10.34.36
  !   v4 10.10.34.36     system      TCP fail  5009 ms  connection timed out  HTTPS no answer — died in the connect phase after 10003 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: deadline has elapsed
  !   v4 45.83.223.193   DoH only    TCP ok    225 ms  HTTPS no answer — died in the connect phase after 143 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): Connection reset by peer (os error 54)
error:   verdict: POISONED DNS — the system answer is a private/reserved address (a hijack) and does not work; no trusted view is needed to see that
error:   the name is answered by someone else (poisoning or a stale cache); do not trust it
  next: give the API a path that resolves remotely — `setup` already retries
        through NodeMaven when --nm-user/--nm-pass are given, or pass
        --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'

  ✓   verdict: the API answers through 'NodeMaven direct (bootstrap)' - give setup that URL with --api-proxy
➜  SurgeChain git:(main) surgechain devices
  account: the one setup saved (state.json)
  !   api.mullvad.net is unreachable directly: probe https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  Surge's HTTP proxy answers on http://127.0.0.1:6152 - trying it (exits via Mullvad)
  retrying the API through NodeMaven directly (bootstrap path: no usable Surge listener; the credentials setup saved)
  ✓   api.mullvad.net reachable through NodeMaven
5/5 device slots used
    2026-12-14T08:48:12+00:00    dear prawn             10.153.145.11/32     193fb8a0-d480-4ac0-bfab-44cde1267910
    2026-12-28T18:44:20+00:00    active husky           10.172.166.250/32    972252d2-15e8-4f2c-b278-e5f2aeba61a6
    2026-12-30T12:43:30+00:00    mellow alien           10.141.104.21/32     ee5cb7e7-7bfd-476d-9989-f67d949c8495
    2026-12-30T12:51:56+00:00    novel boa              10.164.149.217/32    dfccf3bc-0845-466b-9728-8e0c388ccd83
    2026-12-30T12:52:09+00:00    cool swan              10.163.212.243/32    1e7246e9-1357-4898-a170-ba3034c18939
➜  SurgeChain git:(main) surgechain show          # local state, secrets redacted
{
  "version": "2.3.0",
  "created": "2026-12-30T12:52:17.076Z",
  "mullvad_account": "…redacted",
  "wireguard": {
    "private_key": "…redacted (use --secrets)",
    "public_key": "AwbuaLs23dgE5HvYKcawgwI13JtHUwlRHuxxWT6CTnI=",
    "self_ip": "10.163.212.243",
    "self_ip_v6": "fc00:bbbb:bbbb:bb01:d:0:23:d4f3",
    "dns": "10.64.0.1",
    "mtu": 1280,
    "device_id": "1e7246e9-1357-4898-a170-ba3034c18939",
    "device_name": "cool swan"
  },
  "relay": {
    "hostname": "de-ber-wg-102",
    "location": "de-ber",
    "ipv4": "152.233.51.33",
    "ipv6": "2a02:6ea0:5e03:4::f001",
    "public_key": "MtogyH8/s2OsJls9gmCi+HpJE+lqsA7Mj58f7pDihTA=",
    "tcp_port": 443
  },
  "bridge": {
    "listen_host": "127.0.0.1",
    "listen_port": 51820,
    "tcp_ports": [
      443,
      80,
      5001
    ],
    "idle_reconnect": 0.0
  },
  "nodemaven": {
    "base_user": "ZuanZuan_gmail_com",
    "password": "…redacted",
    "username": "ZuanZuan_gmail_com-country-gb-isp-bt-sid-db1a738a4f741-filter-medium",
    "sid": "db1a738a4f741",
    "location": {
      "country": "gb",
      "region": null,
      "city": null,
      "raw": "UK"
    },
    "location_label": "UK",
    "host": "gate.nodemaven.com",
    "port": 1080,
    "proxy_name": "NodeMaven-GB",
    "host_ips": [
      "135.148.71.151",
      "135.148.49.152",
      "135.148.71.152",
      "135.148.25.136",
      "51.81.116.179"
    ]
  },
  "process_rule": null,
  "conf_path": "/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf",
  "dns_fallback": false,
  "leak_guard": true
}
END_TERMINAL_TRANSCRIPT


]