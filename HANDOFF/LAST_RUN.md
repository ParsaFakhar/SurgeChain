we've been having issues connecting to api.mullvad.net, this session managed to connect to it and register a device/slot but it is extremely low

here is the terminal output: (Mullvad app is Quit/ Surge is Quit as well)

this session is debuggin session, as the project worked but with many errors and need optimization

[

BEGIN_TERMINAL_TRANSCRIPT 2026-12-28T22:28:52Z
➜  SurgeChain git:(main) git pull
remote: Enumerating objects: 21, done.
remote: Counting objects: 100% (21/21), done.
remote: Compressing objects: 100% (12/12), done.
remote: Total 16 (delta 10), reused 10 (delta 4), pack-reused 0 (from 0)
Unpacking objects: 100% (16/16), 10.58 KiB | 71.00 KiB/s, done.
From https://github.com/ParsaFakhar/SurgeChain
   fcaf70a..c0148a8  main       -> origin/main
Updating fcaf70a..c0148a8
Fast-forward
 HANDOFF/FINAL.md   | 239 +++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++------------------------------------------------------------
 HANDOFF/SOURCES.md |   1 +
 HANDOFF/STATE.md   |  94 +++++++++++++++++++++++++++++-----------------------------
 3 files changed, 191 insertions(+), 143 deletions(-)
➜  SurgeChain git:(main) pwd
/Users/ZuanZuan/Documents/SurgeChain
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
➜  SurgeChain git:(main) surgechain service uninstall
service removed
➜  SurgeChain git:(main) cargo build --release
./target/release/surgechain install        # overwrites the stale PATH copy + repoints the agent
command -v surgechain                      # must name the copy install just wrote
surgechain --version                       # 2.3.0
surgechain doctor --network                # expect: RESERVED/PRIVATE flag + POISONED DNS if the resolver still answers 10.10.34.36
grep -i mullvad /etc/hosts                 # a hosts entry? remove it, then: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
surgechain devices                         # expect 0 rows (live API list — your "no slot registered" claim)
surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service

surgechain verify                          # handshake, tunnel DNS, NodeMaven
tail -40 ~/.surgechain/bridge.log          # relay TCP refusals/timeouts → surgechain relay --mullvad-location 'Sweden/Gothenburg'

   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 17.04s
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  plain `surgechain` currently runs /Users/ZuanZuan/bin/surgechain (earlier on PATH); installing there so the shell picks up this build
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 4483), took 1.1 s to bind
  ✓   LaunchAgent now runs /Users/ZuanZuan/bin/surgechain
  ✓   shim: udp/51820 listening (surgechai pid 4483)
  next:  surgechain verify
/Users/ZuanZuan/bin/surgechain
surgechain 2.3.0
▸ doctor --network: every route to api.mullvad.net
  config: nm-user ZuanZuan_gmail_com, location UK, isp bt
  resolvers: 1.1.1.2, 9.9.9.9
  DNS api.mullvad.net          ok       65 ms  10.10.34.35  !! RESERVED/PRIVATE — a hijacked answer, not the real host
  DNS gate.nodemaven.com       ok      123 ms  51.38.159.233, 54.36.82.80
  TCP 1.1.1.1:443   ok     1076 ms
  TCP 9.9.9.9:443   ok      121 ms
  Mullvad app: GUI not running (only the background daemon - normal after quitting)
  !   direct                     fail     58 ms, probe https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Connection refused (os error 61)
  ✓   NodeMaven, base login      ok     4798 ms, HTTP 206 (Range honored, 1 B)
  ✓   NodeMaven, targeted login  ok     1701 ms, HTTP 206 (Range honored, 1 B)

▸ deep probe: is the answer honest, and does the address open?
  system answer: 1 v4 (10.10.34.35) · no AAAA
error:   !! api.mullvad.net resolves to 10.10.34.35 — a private/reserved address; a public API name can never legitimately live there
error:   this is a HIJACKED answer (an /etc/hosts entry or poisoned DNS), not a block: connecting there blackholes → os error 60
  next: check `grep -i mullvad /etc/hosts` and the router/ISP resolver; the NodeMaven
        route resolves remotely (socks5h), so it bypasses this hijack — `setup` retries through it
  !   trusted DoH (NodeMaven): 45.83.223.193 (TTL 60) — DIFFERENT from the system answer 10.10.34.35
  !   v4 10.10.34.35     system      TCP fail  21 ms  Connection refused (os error 61)  HTTPS no answer — died in the connect phase after 45 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Connection refused (os error 61)
  !   v4 45.83.223.193   DoH only    TCP ok    157 ms  HTTPS no answer — died in the tls phase after 10003 ms: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
error:   verdict: POISONED DNS — the system answer is a private/reserved address (a hijack) and does not work; no trusted view is needed to see that
error:   the name is answered by someone else (poisoning or a stale cache); do not trust it
  next: give the API a path that resolves remotely — `setup` already retries
        through NodeMaven when --nm-user/--nm-pass are given, or pass
        --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'

  ✓   verdict: the API answers through 'NodeMaven, base login' - give setup that URL with --api-proxy
Mullvad account number (16 digits): 1234567890123456
error: request to https://api.mullvad.net/auth/v1/token failed: error sending request for url (https://api.mullvad.net/auth/v1/token): client error (Connect): tcp connect error: Connection refused (os error 61)

  api.mullvad.net is unreachable from this network. If your ISP
  blocks it (common where VPNs are filtered), give it a path:

    --api-proxy 'socks5h://<proxy-user>:<proxy-pass>@gate.nodemaven.com:1080'
        through the same NodeMaven proxy the chain uses; or
    --api-proxy http://127.0.0.1:6152
        through Surge's HTTP proxy, if Surge is running; or
    export SURGECHAIN_API_PROXY=...   # same value for every command

  `surgechain setup` already retries through NodeMaven by itself when
  --nm-user/--nm-pass are given and --api-proxy is not.
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-1c2057121af1b-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  ✓   auth ok, exit 165.120.109.255 - GB England Birmingham - AS2856 British Telecommunications Limited
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Connection refused (os error 61)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
  ✓   api.mullvad.net reachable through NodeMaven
▸ Mullvad: registering a dedicated WireGuard device
Mullvad device slots: 4/5
  ✓ registered device 'rested diver' → 10.158.200.77/32
  relay: no-osl-wg-101 (141.98.253.5) · Norway/Oslo
LaunchAgent installed and started: /Users/ZuanZuan/Library/LaunchAgents/net.surgechain.udp2tcp.plist
  ✓   shim: udp/51820 listening (surgechai pid 4870)
  ✓   shim: udp/51820 listening (surgechai pid 4870)
▸ verifying (before the profile is written)
  [1/3] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (172 ms)
▸ wrote /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf (backup: Test.conf.bak-20261229-013859)

────────────────────────────────────────────────────────────────────────
  Mullvad exit : no-osl-wg-101 → 10.158.200.77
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
  ✓   shim: udp/51820 listening (surgechai pid 4870)
  [1/3] WireGuard handshake: local shim → relay, over TCP
  · probing with the profile's own key: if Surge is already running
    this profile, the probe takes over the session for a moment and
    Surge re-handshakes right after. --no-wg-check skips the probe.
  ✓ WireGuard handshake over TCP 443 (168 ms)
  ✓ data plane: DNS through the tunnel answered 45.83.223.209
  [3/3] NodeMaven credentials (direct, not through the tunnel)
  ✓ NodeMaven reachable, exit IP 165.120.109.255 — GB England Birmingham - AS2856 British Telecommunications Limited
[udp2tcp] TCP 141.98.253.165:80 failed: Connection refused (os error 61)
[udp2tcp] TCP 141.98.253.165:5001 failed: Connection refused (os error 61)
[udp2tcp] all TCP ports failed (Connection refused (os error 61))
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP 141.98.253.165:443 failed: connection timed out
[udp2tcp] TCP 141.98.253.165:80 failed: connection timed out
[udp2tcp] TCP 141.98.253.165:5001 failed: connection timed out
[udp2tcp] all TCP ports failed (connection timed out)
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] listening on udp://127.0.0.1:51820 -> tcp://141.98.253.165:443/80/5001
udp2tcp shim on udp://127.0.0.1:51820 — Ctrl-C to stop
[udp2tcp] TCP up -> 141.98.253.165:443
[udp2tcp] listening on udp://127.0.0.1:51820 -> tcp://141.98.253.5:443/80/5001
udp2tcp shim on udp://127.0.0.1:51820 — Ctrl-C to stop
[udp2tcp] TCP up -> 141.98.253.5:443
➜  SurgeChain git:(main) scutil --dns                                   # what macOS would ask, in order
dscacheutil -q host -a name api.mullvad.net    # does the name resolve at all?
dscacheutil -q host -a name am.i.mullvad.net
curl -sS -m 8 https://am.i.mullvad.net/json    # through whatever route is up
DNS configuration

resolver #1
  nameserver[0] : 1.1.1.2
  nameserver[1] : 9.9.9.9
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  domain   : 254.169.in-addr.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300200

resolver #4
  domain   : 8.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300400

resolver #5
  domain   : 9.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300600

resolver #6
  domain   : a.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300800

resolver #7
  domain   : b.e.f.ip6.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 301000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 1.1.1.2
  nameserver[1] : 9.9.9.9
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
name: api.mullvad.net
ipv6_address: 2001:4188:2:600:10:10:34:35

name: api.mullvad.net
ip_address: 10.10.34.35

name: am.i.mullvad.net
ipv6_address: 2001:4188:2:600:10:10:34:35

name: am.i.mullvad.net
ip_address: 10.10.34.35

curl: (7) Failed to connect to am.i.mullvad.net port 443 after 37 ms: Couldn't connect to server
➜  SurgeChain git:(main) surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 4870
last exit code = (never exited)
state = active
state = active
  ✓ shim: udp/51820 listening (surgechai pid 4870)
➜  SurgeChain git:(main) chrome_london
➜  SurgeChain git:(main) surgechain relay --mullvad-location 'Netherlands/Amsterdam'
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  !   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): operation timed out
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
  ! sending https://api.mullvad.net/app/v1/relays timed out; retrying once
  Surge's HTTP proxy answers on http://127.0.0.1:6152 - trying it
  ✓   api.mullvad.net reachable through Surge's proxy
relay → nl-ams-wg-201 (169.150.196.2) tcp 443
error: unterminated surgechain managed block in the profile; refusing to rewrite (restore the closing marker or the backup first)
END_TERMINAL_TRANSCRIPT


]

the chrome command in the terminal actually runs this:

[

# @desc Launch a separate Chrome instance on London time, using its own profile in ~/chrome-london (chrome_london [url ...])
chrome_london() {
  local bin="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
  [[ -x "$bin" ]] || { print -u2 -- "✗ Chrome not found: $bin"; return 1 }

  TZ="Europe/London" "$bin" --user-data-dir="$HOME/chrome-london" "$@" >/dev/null 2>&1 &!
}


]

the weird thing is, on surge, after managing to turn on the Enhanced mode, i went straight to https://ipinfo.io and it said UK

one thing i noticed is when the chrome was down the test profile showed ping 131ms on mullvad but node-maven 1165ms but when chrome was up, suddenly mullvad'stest gave 4450ms and nodemaven's was mostly fail on the residential uk, here is some test in the policy section of Surge app:

[

02:05:35.328606  Start TCP relay test for: Mullvad
02:05:35.329942  Proxy protocol: WireGuard
02:05:35.346933  [DNS] Use cached DNS result for bing.com. A record count: 2, AAAA record count: 0
02:05:35.347488  [WireGuard-DNS] Remote DNS completed, using record: 150.171.28.10
02:05:42.474895  [Testing] Start second test
02:05:48.283107  Connect through Mullvad to http://bing.com/ successfully. RTT: 5807 ms
02:05:48.285358  Total time cost for a single HTTP request: 7142 ms
[Test Completed]

02:06:27.922354  Start UDP relay test for: Mullvad
02:06:27.923511  Proxy protocol: WireGuard
02:06:30.606429  Testing UDP Proxy relay Mullvad with apple.com@1.0.0.1 completed. RTT: 2674 ms
[Test Completed]

02:06:33.271893  Start UDP NAT type test for: Mullvad
02:06:33.273076  Proxy protocol: WireGuard
02:06:38.274519  UDP NAT type: DNS Failed
02:06:38.277555  Outbound IP: (null)
[Test Completed]

02:06:43.764847  Start download speed test for: Mullvad
02:06:43.766284  Test URL: https://mensura.cdn-apple.com/api/v1/gm/large
02:06:43.766858  Concurrency: 4. Maximum duration: 10s.
02:06:44.764752  0.00-1.00 sec: 0 B/s (0.00 Mbps)
02:06:45.764834  1.00-2.00 sec: 0 B/s (0.00 Mbps)
02:06:46.764955  2.00-3.00 sec: 0 B/s (0.00 Mbps)
02:06:47.764981  3.00-4.00 sec: 0 B/s (0.00 Mbps)
02:06:48.764723  4.00-5.00 sec: 0 B/s (0.00 Mbps)
02:06:49.764894  5.00-6.00 sec: 0 B/s (0.00 Mbps)
02:06:50.765003  6.00-7.00 sec: 0 B/s (0.00 Mbps)
02:06:51.764974  7.00-8.00 sec: 0 B/s (0.00 Mbps)
02:06:52.764891  8.00-9.00 sec: 0 B/s (0.00 Mbps)
02:06:53.764848  9.00-10.00 sec: 0 B/s (0.00 Mbps)
02:06:53.770126  Total bytes: 0 B (0 B)
02:06:53.770727  Avg: 0.00 MB/s (0.00 Mbps)
02:06:53.771073  Median: 0.00 MB/s (0.00 Mbps)
[Test Completed]

02:06:56.064884  Start upload speed test for: Mullvad
02:06:56.066039  Test URL: https://speed.cloudflare.com/__up
02:06:56.066478  Concurrency: 4. Maximum duration: 10s. Maximum data size: 1.00 GB
02:06:57.064725  0.00-1.00 sec: 0 B/s (0.00 Mbps)
02:06:58.064900  1.00-2.00 sec: 0 B/s (0.00 Mbps)
02:06:59.064846  2.00-3.00 sec: 0 B/s (0.00 Mbps)
02:07:00.064913  3.00-4.00 sec: 0 B/s (0.00 Mbps)
02:07:01.064864  4.00-5.00 sec: 0 B/s (0.00 Mbps)
02:07:02.065091  5.00-6.00 sec: 0 B/s (0.00 Mbps)
02:07:02.462795  Error: TCP error: Connection reset.
02:07:02.474089  Total bytes: 0 B (0 B)
02:07:02.475078  Avg: 0.00 MB/s (0.00 Mbps)
02:07:02.475553  Median: 0.00 MB/s (0.00 Mbps)
[Test Completed]

02:07:05.987431  Start TCP relay test for: Mullvad
02:07:05.989282  Proxy protocol: WireGuard
02:07:06.009187  [DNS] Use cached DNS result for bing.com. A record count: 2, AAAA record count: 0
02:07:06.009841  [WireGuard-DNS] Remote DNS completed, using record: 150.171.28.10
02:07:11.095374  [Testing] Start second test
02:07:11.254490  Connect through Mullvad to http://bing.com/ successfully. RTT: 159 ms
02:07:11.255470  Total time cost for a single HTTP request: 5105 ms
[Test Completed]

]

[

Check configuration
The configuration test is successful

Network configuration
Primary IPv4 interface: en0
Primary IPv4 address: 172.20.10.9
Default IPv4 router: 172.20.10.1
Primary IPv6 interface: N/A
Primary IPv6 address: N/A
Effective DNS server: 10.64.0.1
No Encrypted DNS server

Router
Ping 172.20.10.1: 3 ms

DNS
❌ DNS timeout: 10.64.0.1:53

Direct Policy
Direct connection to http://bing.com/: 123 ms

Proxy
⚠️ Connect through NodeMaven-GB to http://bing.com/ failed.
Error: Timeout (Waiting Proxy Response)
⚠️ Connect through Mullvad to http://bing.com/ failed.
Error: TCP error: Connection reset.

UDP Proxy Relay
⚠️ Testing UDP Proxy relay Mullvad with apple.com@1.0.0.1 failed.
Error: Timeout
⚠️ Testing UDP Proxy relay NodeMaven-GB with apple.com@1.0.0.1 failed.
Error: Timeout

[Test completed]

]

one note is that, we should never directly connect to nodemaven, only throught Mullvad this should happen.

[

Check configuration
The configuration test is successful

Network configuration
Primary IPv4 interface: en0
Primary IPv4 address: 172.20.10.9
Default IPv4 router: 172.20.10.1
Primary IPv6 interface: N/A
Primary IPv6 address: N/A
Effective DNS server: 10.64.0.1
No Encrypted DNS server

Router
Ping 172.20.10.1: 3 ms

DNS
❌ DNS timeout: 10.64.0.1:53

Direct Policy
Direct connection to http://bing.com/: 119 ms

Proxy
Connect through Mullvad to http://bing.com/ successfully.
RTT: 1115 ms
Total time cost for a single HTTP request: 294 ms
Connect through NodeMaven-GB to http://bing.com/ successfully.
RTT: 211 ms
Total time cost for a single HTTP request: 2312 ms

UDP Proxy Relay
Testing UDP Proxy relay Mullvad with apple.com@1.0.0.1 completed.
RTT: 1232 ms
Testing UDP Proxy relay NodeMaven-GB with apple.com@1.0.0.1 completed.
RTT: 1244 ms

[Test completed]

]

---------------------

i tried changing the mullvad country to Amsterdam instead of Oslo:

also remove the "asking for mullvad number as that part is correct, you should already have the info from the setup command

"

[

Check configuration
The configuration test is successful

Network configuration
Primary IPv4 interface: en0
Primary IPv4 address: 172.20.10.9
Default IPv4 router: 172.20.10.1
Primary IPv6 interface: N/A
Primary IPv6 address: N/A
Effective DNS server: 10.64.0.1
No Encrypted DNS server

Router
Ping 172.20.10.1: 3 ms

DNS
❌ DNS timeout: 10.64.0.1:53

Direct Policy
Direct connection to http://bing.com/: 131 ms

Proxy
⚠️ Connect through NodeMaven-GB to http://bing.com/ failed.
Error: Timeout (Proxy Handshake)
⚠️ Connect through Mullvad to http://bing.com/ failed.
Error: DNS lookup failed: no answer for bing.com from 10.64.0.1:53 in 5s

UDP Proxy Relay
⚠️ Testing UDP Proxy relay Mullvad with apple.com@1.0.0.1 failed.
Error: Timeout
⚠️ Testing UDP Proxy relay NodeMaven-GB with apple.com@1.0.0.1 failed.
Error: Timeout

[Test completed]

]

the surge app has some pre values in many places, many things are clicked and make sure to give a list of what things should be ON, and what things should be OFF and what values and numbers must be in what field, for example, does anything need to be written in the DNS section of the Surge app? given how much error it gives?

btw this new command is not connecting at all,

also if there is a way to create a rotate command but for mullvad, that would be great, for example rotating on Norway/Oslo on another server, or maybe get an argument to even change the country

add all these tasks as the session might get cut off, this needs researching i guess and a lot of work, especially the dns error, is it something related to my mac? any extension that might be intercepting? bad code? bad route or DNS resolver?...

one last thing the path of the SurgeChain folder is in Document folder in mac, note that, all the names here are fake, for example /Users/ZuanZuan is not my real path, as the name is fake not my real username, keep these in mind while coding, try to avoid Hard coded stuff, use modern practices for coding