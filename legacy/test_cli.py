#!/usr/bin/env python3
"""End-to-end CLI smoke test (offline): setup --dry-run, rotate, relay, show,
plus LaunchAgent plist validity. No Mullvad account, no network beyond a
localhost mock of the public relay list.
"""
import io
import json
import os
import plistlib
import stat
import sys
import tempfile
import threading
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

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


RELAYS = {
    "locations": {
        "no-osl": {"country": "Norway", "city": "Oslo"},
        "no-svg": {"country": "Norway", "city": "Stavanger"},
        "se-got": {"country": "Sweden", "city": "Gothenburg"},
    },
    "wireguard": {
        "port_ranges": [[4000, 33433]], "ipv4_gateway": "10.64.0.1",
        "ipv6_gateway": "fc00:bbbb:bbbb:bb01::1",
        "relays": [
            {"hostname": "no-osl-wg-001", "location": "no-osl", "active": True,
             "ipv4_addr_in": "176.125.235.71", "public_key": "PUBOSLO1=", "weight": 100},
            {"hostname": "no-svg-wg-001", "location": "no-svg", "active": True,
             "ipv4_addr_in": "185.213.154.70", "public_key": "PUBSVG1=", "weight": 100},
            {"hostname": "se-got-wg-001", "location": "se-got", "active": True,
             "ipv4_addr_in": "185.213.154.66", "public_key": "PUBGOT1=", "weight": 100},
        ],
    },
}


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps(RELAYS).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = ThreadingHTTPServer(("127.0.0.1", 0), RelayHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
sc.MULLVAD_API = f"http://127.0.0.1:{srv.server_address[1]}"

TMP = Path(tempfile.mkdtemp(prefix="surgechain-cli-"))
CACHE = TMP / "relays.json"
CACHE.write_text(json.dumps(RELAYS))
CONF = TMP / "Test.conf"
CONF.write_text("[General]\nloglevel = notify\n# the user's old profile\n")
STATE = TMP / "state"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    try:
        with redirect_stdout(out), redirect_stderr(err):
            sc.main(argv)
    except SystemExit as exc:
        code = exc.code or 0
    return code, out.getvalue(), err.getvalue()


COMMON = ["--state-dir", str(STATE), "--nm-user", "user@example.com",
          "--nm-pass", "test-password"]

code, out, err = run(["setup", "--dry-run", "--relay-cache", str(CACHE),
                      "--location", "Norway/Oslo", "--conf", str(CONF),
                      "--sid", "abc1234567890", "--no-verify"] + COMMON)
check("setup --dry-run exits 0", (code, err), (0, ""))
conf = CONF.read_text()
check("conf written", "[WireGuard mullvad]" in conf, True)
check("old profile backed up",
      any(p.read_text().startswith("[General]\nloglevel = notify")
          for p in TMP.glob("Test.conf.bak-*")), True)
check("residential username in the conf",
      "user@example.com-country-no-city-oslo-sid-abc1234567890-filter-medium" in conf, True)
check("policy renamed to the country", "NodeMaven-NO = socks5" in conf, True)
check("chrome rule follows the rename",
      "PROCESS-NAME,/Applications/Google Chrome.app/,NodeMaven-NO,include-children" in conf, True)
check("Norway relay chosen", "no-osl-wg-001" in conf or "no-svg-wg-001" in conf, True)
check("loglevel dropped (removed in Surge Mac 6.13.0)",
      "\nloglevel" in conf, False)
check("skip-proxy dropped", "skip-proxy" in conf, False)
check("always-real-ip dropped", "always-real-ip" in conf, False)
check("tun-excluded-routes kept", "tun-excluded-routes = " in conf, True)
check("loopback endpoint", "endpoint = 127.0.0.1:51820" in conf, True)
check("state file is 0600",
      stat.S_IMODE((STATE / "state.json").stat().st_mode), 0o600)
check("state dir is 0700", stat.S_IMODE(STATE.stat().st_mode), 0o700)
check("setup explains the next steps", "reload the profile" in out, True)

st = json.loads((STATE / "state.json").read_text())
check("dry-run made no account call", st["mullvad_account"], None)
check("dry-run device is marked", st["wireguard"]["device_id"], "dry-run")

# ── rotate ──────────────────────────────────────────────────────────────
code, out, err = run(["rotate", "--state-dir", str(STATE), "--no-proxy-check",
                      "--sid", "fedcba9876543"])
check("rotate exits 0", (code, err), (0, ""))
conf2 = CONF.read_text()
check("rotate changed the session id", "sid-fedcba9876543" in conf2, True)
check("rotate kept the location", "-country-no-city-oslo-" in conf2, True)
check("rotate kept the Mullvad key", st["wireguard"]["private_key"] in conf2, True)
check("rotate backed up the previous conf",
      len(list(TMP.glob("Test.conf.bak-*"))) >= 2, True)

# ── relay switch (mock API) ─────────────────────────────────────────────
code, out, err = run(["relay", "--state-dir", str(STATE),
                      "--mullvad-location", "Sweden/Gothenburg",
                      "--tcp-ports", "80,443,5001", "--no-wg-check"])
check("relay exits 0", (code, err), (0, ""))
conf3 = CONF.read_text()
check("relay switched the peer key", "public-key = PUBGOT1=" in conf3, True)
check("relay switched the bypass route",
      "IP-CIDR,185.213.154.66/32,DIRECT,no-resolve" in conf3, True)
check("relay switched tun-excluded-routes",
      "tun-excluded-routes = 185.213.154.66/32" in conf3, True)
check("relay switched the TCP port", "TCP 80" in conf3, True)
check("relay kept the residential session", "sid-fedcba9876543" in conf3, True)
st2 = json.loads((STATE / "state.json").read_text())
check("fallback port order stored", st2["bridge"]["tcp_ports"], [80, 443, 5001])

# ── show ────────────────────────────────────────────────────────────────
code, out, err = run(["show", "--state-dir", str(STATE), "--conf-only"])
check("show --conf-only prints the profile", out, conf3)
code, out, err = run(["show", "--state-dir", str(STATE)])
check("show redacts the private key", "redacted" in out, True)
check("show does not leak the key", st2["wireguard"]["private_key"] in out, False)
code, out, err = run(["show", "--state-dir", str(STATE), "--secrets"])
check("show --secrets prints the key", st2["wireguard"]["private_key"] in out, True)

# ── verify with the WG probe disabled (no shim running here) ────────────
code, out, err = run(["verify", "--state-dir", str(STATE),
                      "--no-wg-check", "--no-proxy-check"])
check("verify --no-wg-check --no-proxy-check is a no-op success", code, 0)

# ── missing inputs fail cleanly when there is no terminal ───────────────
code, out, err = run(["setup", "--dry-run", "--relay-cache", str(CACHE),
                      "--state-dir", str(TMP / "s2"), "--nm-user", "x", "--nm-pass", "y"])
check("no --location + no tty = clear error",
      (code, "--location is required" in err), (1, True))
code, out, err = run(["setup", "--dry-run", "--relay-cache", str(CACHE),
                      "--state-dir", str(TMP / "s3"), "--location", "Norway"])
check("no credentials + no tty = clear error",
      (code, "NodeMaven credentials required" in err), (1, True))
check("ask() never prompts without a tty", sc.ask("anything"), None)

# ── interactive mode: missing answers are asked for on a terminal ───────
import builtins
import getpass
import pty

master, slave = pty.openpty()
old_stdin = sys.stdin
sys.stdin = os.fdopen(slave, "r")
real_input, real_getpass = builtins.input, getpass.getpass
answers = iter(["Norway/Oslo", "user@example.com"])
seen_prompts = []


def fake_input(prompt=""):
    seen_prompts.append(prompt)
    return next(answers)


builtins.input = fake_input
getpass.getpass = lambda prompt="": "test-password"
CONF2 = TMP / "Interactive.conf"
code, out, err = run(["setup", "--dry-run", "--relay-cache", str(CACHE),
                      "--state-dir", str(TMP / "s4"), "--conf", str(CONF2),
                      "--no-verify"])
builtins.input, getpass.getpass = real_input, real_getpass
sys.stdin = old_stdin
os.close(master)
check("interactive setup succeeds with no flags", (code, err), (0, ""))
check("it asked for the country", any("Residential location" in p for p in seen_prompts), True)
check("it asked for the username", any("NodeMaven username" in p for p in seen_prompts), True)
check("interactive answers reached the profile",
      "-country-no-city-oslo-" in CONF2.read_text(), True)

# ── LaunchAgent plist ───────────────────────────────────────────────────
plist = plistlib.loads(sc.PLIST_TEMPLATE.format(
    label=sc.PLIST_LABEL, python="/usr/bin/python3",
    script="/Users/me/surgechain.py", state_dir="/Users/me/.surgechain",
    log="/Users/me/.surgechain/bridge.log").encode())
check("plist Label", plist["Label"], "net.surgechain.udp2tcp")
check("plist runs the bridge subcommand",
      plist["ProgramArguments"][2:], ["bridge", "--state-dir", "/Users/me/.surgechain"])
check("plist KeepAlive", plist["KeepAlive"], True)
check("plist RunAtLoad", plist["RunAtLoad"], True)
check("plist logs to the state dir", plist["StandardErrorPath"],
      "/Users/me/.surgechain/bridge.log")
code, out, err = run(["service", "status", "--state-dir", str(STATE)])
check("service control refuses politely off macOS", code, 1)

srv.shutdown()
print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
