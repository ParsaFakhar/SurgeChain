#!/usr/bin/env python3
"""Tests for NodeMaven username construction, location parsing and conf rendering."""
import os, sys, json, tempfile, pathlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import surgechain as sc

fails = 0
def check(name, got, want):
    global fails
    ok = got == want
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails += 1
        print("   got ", got)
        print("   want", want)

# ── location parsing ────────────────────────────────────────────────────
check("Norway", sc.parse_location("Norway"),
      {"country": "no", "region": None, "city": None, "raw": "Norway"})
check("Norway/Oslo", sc.parse_location("Norway/Oslo"),
      {"country": "no", "region": None, "city": "oslo", "raw": "Norway/Oslo"})
check("UK -> gb", sc.parse_location("UK")["country"], "gb")
check("United Kingdom -> gb", sc.parse_location("United Kingdom")["country"], "gb")
check("USA -> us", sc.parse_location("USA")["country"], "us")
check("3-part", sc.parse_location("US/California/Los Angeles"),
      {"country": "us", "region": "california", "city": "los_angeles", "raw": "US/California/Los Angeles"})
check("raw code", sc.parse_location("no")["country"], "no")
check("accent folding", sc.parse_location("Sweden/Malmö")["city"], "malmo")
check("multi-word city", sc.parse_location("US/New York")["city"], "new_york")

# ── username grammar (order + separators) ───────────────────────────────
U = "user@example.com"
loc = sc.parse_location("Norway/Oslo")
check("country only",
      sc.build_nodemaven_username(U, sc.parse_location("Norway"), sid="abc1234567890"),
      "user@example.com-country-no-sid-abc1234567890-filter-medium")
check("country + city",
      sc.build_nodemaven_username(U, loc, sid="abc1234567890"),
      "user@example.com-country-no-city-oslo-sid-abc1234567890-filter-medium")
check("isp like the user's original",
      sc.build_nodemaven_username(U, sc.parse_location("UK"), sid="1cf9f5ff0cfa4", isp="bt"),
      "user@example.com-country-gb-isp-bt-sid-1cf9f5ff0cfa4-filter-medium")
check("full order",
      sc.build_nodemaven_username(U, sc.parse_location("US/California/Los Angeles"),
                                  sid="abc1234567890", isp="verizon", mobile=True,
                                  ipv4_only=True, ttl=500, norotate=True, speed_fast=True),
      "user@example.com-country-us-region-california-city-los_angeles-isp-verizon"
      "-type-mobile-ipv4-true-sid-abc1234567890-ttl-8m20s-filter-medium-speed-fast-norotate-true")
check("zip replaces region/city",
      sc.build_nodemaven_username(U, sc.parse_location("US/California/Los Angeles"),
                                  sid="abc1234567890", zip_code="90039"),
      "user@example.com-country-us-zip-90039-sid-abc1234567890-filter-medium")
check("rotating drops sid",
      sc.build_nodemaven_username(U, loc, sid=None, rotating=True),
      "user@example.com-country-no-city-oslo-filter-medium")
check("dashboard string is stripped to base user",
      sc.build_nodemaven_username("user@example.com-country-gb-isp-bt-sid-1cf9f5ff0cfa4-filter-medium",
                                  loc, sid="abc1234567890"),
      "user@example.com-country-no-city-oslo-sid-abc1234567890-filter-medium")
check("ttl formatting", sc.fmt_ttl(500), "8m20s")
check("ttl clamp low", sc.fmt_ttl(5), "1m")
check("ttl clamp high", sc.fmt_ttl(999999), "24h")
check("sid length", len(sc.new_sid()), 13)

# ── config rendering ────────────────────────────────────────────────────
state = {
    "version": sc.VERSION,
    "wireguard": {"private_key": "PRIVKEY=", "self_ip": "10.69.122.190",
                  "self_ip_v6": "fc00:bbbb:bbbb:bb01::6:7abd", "dns": "10.64.0.1", "mtu": 1280},
    "relay": {"hostname": "no-osl-wg-001", "ipv4": "176.125.235.71",
              "public_key": "PUBKEY=", "tcp_port": 443},
    "bridge": {"listen_host": "127.0.0.1", "listen_port": 51820},
    "nodemaven": {"username": "user@example.com-country-no-city-oslo-sid-abc1234567890-filter-medium",
                  "password": "test-password", "proxy_name": "NodeMaven-NO",
                  "location": {"country": "no"}, "location_label": "Norway/Oslo",
                  "host": "gate.nodemaven.com", "port": 1080},
    "process_rule": None,
}
conf = sc.render_conf(state)
checks = [
    ("wg proxy line", "Mullvad = wireguard, section-name=mullvad" in conf),
    ("socks5 chain", "underlying-proxy=Mullvad" in conf),
    ("udp-relay kept", "udp-relay=true" in conf),
    ("block-quic kept", "block-quic=adaptive" in conf),
    ("endpoint is loopback", "endpoint = 127.0.0.1:51820" in conf),
    ("peer pubkey from relay", "public-key = PUBKEY=" in conf),
    ("self-ip has no /32", "self-ip     = 10.69.122.190\n" in conf),
    ("relay bypass rule", "IP-CIDR,176.125.235.71/32,DIRECT,no-resolve" in conf),
    ("tun-excluded-routes", "tun-excluded-routes = 176.125.235.71/32" in conf),
    ("chrome rule rewritten", "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-NO,include-children" in conf),
    ("FINAL Mullvad", "FINAL,Mullvad" in conf),
    ("bypass rule precedes FINAL",
     conf.index("IP-CIDR,176.125.235.71") < conf.index("FINAL,Mullvad")),
    ("bypass rule precedes chrome rule",
     conf.index("IP-CIDR,176.125.235.71") < conf.index("PROCESS-NAME")),
    ("no leftover template braces", "{" not in conf and "}" not in conf),
]
for name, ok in checks:
    check(name, ok, True)

# ── atomic write + backup ───────────────────────────────────────────────
with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d) / "Test.conf"
    p.write_text("OLD CONTENT")
    bak = sc.write_conf(p, conf)
    check("backup kept old content", bak.read_text(), "OLD CONTENT")
    check("new content written", p.read_text(), conf)
    check("no temp file left", list(pathlib.Path(d).glob("*.tmp")), [])

print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
