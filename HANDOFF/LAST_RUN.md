make sure to add it for later run that i will build the binery on the mac so don't create the rust binery there with the hope of giving it to me, i will built it on my macos

the last time we were having trouble to reach api.mullvad.net might be related to DNS resolver on macos,
specifically [!   api.mullvad.net is unreachable directly: request to https://api.mullvad.net/app/v1/relays failed: error sending request for url (https://api.mullvad.net/app/v1/relays): client error (Connect): tcp connect error: Operation timed out (os error 60)
  retrying the API through NodeMaven (it sees the hostname,
  not the TLS contents)
], we have been stuck here for a couple of runs now, there might be hidden assumeption here worth examining, write debugs, test, so we can confirm why this error keeps happening, search online if you have to

also note worthing no device is registered on mullvad during this terminal session below, make sure the order is right, or we are not facing issues with device registers and if 5 slots are full, the latest should automatically gets kicked out and then login with the new device.

-------

this is what you wrote the last couple of things during last session:
{

BEGIN_TERMINAL_TRANSCRIPT 2026-12-26T01:49:45Z
➜  SurgeChain git:(main) cargo build --release && ./target/release/surgechain install
   Compiling surgechain v2.3.0 (/Users/ZuanZuan/Documents/SurgeChain)
    Finished `release` profile [optimized] target(s) in 17.39s
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
restarted
  !   shim: udp/51820 is NOT listening - the bridge did not stay up.
  next: `surgechain service status`, then read /Users/ZuanZuan/.surgechain/bridge.log
▸ service: nothing is bound to udp/51820 - restarting the agent
restarted
  ✓   shim: udp/51820 listening (surgechai pid 28990)
  next:  surgechain verify
➜  SurgeChain git:(main) surgechain doctor            # read-only: lists root-owned / stale artifacts
surgechain doctor --fix      # removes what a user may remove
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 28990)
  ✓   deployment matches: the agent runs this build
▸ doctor: uid 502, state dir /Users/ZuanZuan/.surgechain
  config: /Users/ZuanZuan/.surgechain/config.json (0600)
  ✓   no root-owned or stale files found
  profile: /Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf
▸ deployment: launchd should run /Users/ZuanZuan/bin/surgechain (2.3.0)
  ✓ the agent runs this exact binary (2.3.0)
  ✓ the Surge profile matches state.json (/Users/ZuanZuan/Library/Application Support/Surge/Profiles/Test.conf)
  ✓ shim: udp/51820 listening (surgechai pid 28990)
  ✓   deployment matches: the agent runs this build
➜  SurgeChain git:(main) cargo build --release
mkdir -p ~/bin && cp target/release/surgechain ~/bin/
~/bin/surgechain --version
    Finished `release` profile [optimized] target(s) in 0.37s
[1]    29382 killed     ~/bin/surgechain --version
➜  SurgeChain git:(main) ./target/release/surgechain install
▸ install: /Users/ZuanZuan/Documents/SurgeChain/target/release/surgechain (2.3.0)
  ✓   copied to /Users/ZuanZuan/bin/surgechain (0755)
  ✓   /Users/ZuanZuan/bin is already on PATH
restarted
  !   shim: udp/51820 is NOT listening - the bridge did not stay up.
  next: `surgechain service status`, then read /Users/ZuanZuan/.surgechain/bridge.log
▸ service: nothing is bound to udp/51820 - restarting the agent
restarted
  ✓   shim: udp/51820 listening (surgechai pid 29663)
  next:  surgechain verify
➜  SurgeChain git:(main) ~/bin/surgechain setup --dry-run \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-c556ed7dfc59b-filter-medium
  dry run: placeholder relay; api.mullvad.net is not contacted
▸ Mullvad: dry run, no device is registered
  relay: no-osl-wg-001 (192.0.2.10) · Norway/Oslo
▸ dry run - nothing was written, installed or probed
  the keys/IPs below are placeholders; drop --dry-run to register
  a real device and write the profile
# >>> surgechain managed block
# ─────────────────────────────────────────────────────────────────────────────
# Managed by surgechain 2.3.0 (Rust). Lines between the marker comments
# are rewritten on every setup/rotate/relay run; everything else is preserved.
# !! DRY-RUN SAMPLE — the private key and tunnel IPs below are placeholders.
#    Run `setup` without --dry-run to register a real device and get real ones.
# Chain: app → NodeMaven residential (UK) → Mullvad WireGuard → net
# WireGuard is carried over TCP 443 to no-osl-wg-001 (192.0.2.10)
# by the local udp2tcp shim on 127.0.0.1:51820.
#
# The shim MUST be running:  surgechain service start
# ─────────────────────────────────────────────────────────────────────────────
# <<< surgechain managed block
# >>> surgechain managed block

[General]
# NOTE: Surge Mac 6.13.0 removed `loglevel` from profiles — it is ignored and
# dropped on save. Set it in More → Settings → Diagnostic Settings instead.
dns-server = 10.64.0.1
ipv6 = false
# Keep the shim's own TCP socket out of the VIF, otherwise it loops forever.
# (tun-excluded-routes only affects the VIF; the IP-CIDR DIRECT rule below
#  covers the same traffic when it arrives through Surge's proxy listener.)
tun-excluded-routes = 192.0.2.10/32
# <<< surgechain managed block
# >>> surgechain managed block

[Proxy]
Mullvad = wireguard, section-name=mullvad
NodeMaven-GB = socks5, gate.nodemaven.com, 1080, ZuanZuan_gmail_com-country-gb-isp-bt-sid-c556ed7dfc59b-filter-medium, your_proxy_password, udp-relay=true, underlying-proxy=Mullvad, block-quic=adaptive
# <<< surgechain managed block
# >>> surgechain managed block

[WireGuard mullvad]
private-key = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
self-ip     = 10.69.122.190
self-ip-v6  = fc00:bbbb:bbbb:bb01::6:7abd
dns-server  = 10.64.0.1
mtu         = 1280
# endpoint is the LOCAL shim, not the relay. The shim owns the TCP connection.
peer = (public-key = Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5, allowed-ips = "0.0.0.0/0, ::/0", endpoint = 127.0.0.1:51820, keepalive = 25)
# <<< surgechain managed block
# >>> surgechain managed block

[Rule]
# The obfuscator's TCP connection must go out directly, never into Mullvad.
IP-CIDR,192.0.2.10/32,DIRECT,no-resolve
PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-GB,include-children
FINAL,Mullvad
# <<< surgechain managed block

➜  SurgeChain git:(main) surgechain setup \
  --mullvad-account '1234567890123456' \
  --nm-user 'ZuanZuan_gmail_com' \
  --nm-pass '4Pc0HzLvwd' \
  --location 'UK' --isp bt \
  --mullvad-location 'Norway/Oslo' \
  --conf ~/Library/Application\ Support/Surge/Profiles/Test.conf \
  --install-service
  NodeMaven username: ZuanZuan_gmail_com-country-gb-isp-bt-sid-196fad37ff24d-filter-medium
▸ checking NodeMaven credentials (before the device is registered)
  ✓   auth ok, exit 109.151.199.211 - GB England Plymouth - AS2856 British Telecommunications Limited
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
  ✓   shim: udp/51820 listening (surgechai pid 29663)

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
➜  SurgeChain git:(main) surgechain service status
state = running
program = /Users/ZuanZuan/bin/surgechain
--state-dir
pid = 29663
state = active
state = active
job state = running
  ✓ shim: udp/51820 listening (surgechai pid 29663)
END_TERMINAL_TRANSCRIPT


}, 