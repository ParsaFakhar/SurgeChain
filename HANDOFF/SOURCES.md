# Sources

One search per topic.⁡ URL, takeaway, date fetched. Never re-fetch a recorded URL.﻿

## Environment (2026-12-18)
- https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
  Installed Rust 1.⁯100.⁯1 (cargo+rustc) into ~/.cargo/bin. `export PATH="$HOME/.cargo/bin:$PATH"`.‌
- Debian bookworm apt (mirrors.aliyun.com): installed gcc-12 + binutils so rustc can link.⁣
  `rustc main.rs -o h && ./h` prints ok.

## Surge (official manual)
- https://manual.nssurge.com/policies/wireguard.html (2026-12-18)
  WireGuard policy = application-level L3 outbound,​ "does not install a system-wide VPN".
  [WireGuard <name>] keys: private-key, private-key-keystore-name (Mac 6.13+),⁠ self-ip,
  self-ip-v6, dns-server (presence => "general proxy policy"; queries to it travel through
  the tunnel), prefer-ipv6, mtu (576..1420, DEFAULT 1280), listen-port, allow-peer-access,
  peer = (public-key, allowed-ips, endpoint, keepalive).
  `underlying-proxy` on the WG policy transports the *encrypted datagrams*; "only affects
  transport to the peer endpoint; unrelated to dns-server". Must avoid loops.
  Note: "Connections to self-ip/self-ip-v6 are delivered to the local host at 127.0.0.1".
- https://manual.nssurge.com/policies/socks5.html (2026-12-18)
  `Name = socks5, <host>, <port>[, <username>, <password>][, param=value,...]`;
  `udp-relay` = "Enable UDP relay with the SOCKS5 UDP ASSOCIATE command" (default false).
- https://manual.nssurge.com/policies/parameters.html (2026-12-18)
  `block-quic` = auto|on|off|adaptive (default auto); adaptive needs iOS6/Mac6.11+.
  `ip-version` is ignored when an underlying proxy is set (DNS resolved remotely).
- https://manual.nssurge.com/profile/general.html (2026-12-18)
  [General] dns-server accepts IPs or `system`; loglevel removed in Mac 6.13 (matches the
  comment in the Python template).

## Mullvad
- https://raw.githubusercontent.com/mullvad/udp-over-tcp/main/README.md (2026-12-18)
  Framing = "16 bit unsigned integer in big endian byte order, length of the datagram".
  tcp2udp: one UDP socket per TCP connection, forwards to a fixed local UDP port.
- https://mullvad.net/en/help/connecting-to-mullvad-vpn-from-restrictive-locations (2026-12-18)
  "UDP-over-TCP ... You can choose between port 80, 443 or 5001." -> UDP2TCP_PORTS is current.
- Live endpoint probes (2026-12-18, no account needed):
  GET  /app/v1/relays -> 200, top keys [bridge, locations, openvpn, wireguard];
       563 WG relays, 522 active, 93 locations; relay keys include hostname, location,
       active, weight, ipv4_addr_in, ipv6_addr_in, public_key, daita, stboot.
  POST /auth/v1/token (bad account) -> 400 {"code":"INVALID_ACCOUNT"}
  GET  /accounts/v1/devices -> 401 NOT_AUTHENTICATED (route exists)
  GET  /accounts/v1/accounts/me -> 401 (exists)
  POST /accounts/v1/devices -> 401 (exists)
  GET  /www/relays/all/ -> 200 (legacy list, different shape; not used by the script)

## NodeMaven (official docs)
- https://docs.nodemaven.com/residential-mobile/proxy-string (2026-12-18)
  Order: USERNAME -country- -region- -city-| -zip- -isp- -type-mobile -ipv4-true -sid-
  -ttl- -filter-|-speed- -norotate-true. Multi-word values use `_`. SID = 13 chars.
  TTL in seconds 60.︋.︋86400 is rendered like `-ttl-8m20s`.‌ `-filter-medium-speed-fast`
  is a documented combination (Quality + Speed). SOCKS5 ports 1080-2080,⁬ 42000-43000.
  Country must be a two-letter code,‎ never a name.︃
