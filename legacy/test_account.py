#!/usr/bin/env python3
"""Mullvad account/device API paths against a mock API server.

Covers: token minting + caching, bad-account handling, device listing, the
5-slot eviction rule (newest first), key reuse, the "API still says no room"
retry, chunked transfer decoding and error-body propagation.
No real Mullvad account is touched.
"""
import builtins
import io
import json
import os
import sys
import threading
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


GOOD_ACCOUNT = "1234567890123456"
BASEPOINT = (9).to_bytes(32, "little")

RELAYS = {
    "locations": {
        "no-osl": {"country": "Norway", "city": "Oslo", "latitude": 59.9, "longitude": 10.7},
        "se-got": {"country": "Sweden", "city": "Gothenburg", "latitude": 57.7, "longitude": 11.9},
    },
    "wireguard": {
        "port_ranges": [[53, 53], [4000, 33433]],
        "ipv4_gateway": "10.64.0.1",
        "ipv6_gateway": "fc00:bbbb:bbbb:bb01::1",
        "relays": [
            {"hostname": "no-osl-wg-001", "location": "no-osl", "active": True,
             "ipv4_addr_in": "176.125.235.71", "ipv6_addr_in": "2a03:1b20:8:f011::f001",
             "public_key": "jOUZjMq2PWHDzQxu3jPXktYB7EKeFwBzGZx56cTXXQg=", "weight": 100},
            {"hostname": "se-got-wg-001", "location": "se-got", "active": True,
             "ipv4_addr_in": "185.213.154.66", "ipv6_addr_in": "2a03:1b20:5:f011::f001",
             "public_key": "5JMPeO7gZQ0MRxRtEZBwUZLcxd0FvJm4nOjJs5cQdXg=", "weight": 100},
        ],
    },
}


class Mock:
    """Mutable server-side state so each test can set up its own scenario."""

    def __init__(self):
        self.devices = []
        self.deleted = []
        self.replaced = []
        self.auth_calls = 0
        self.create_calls = 0
        self.hide_one = False          # GET hides the newest device (stale list)
        self.max_devices = 5
        self.seq = 0

    def add(self, name, created):
        self.seq += 1
        d = {"id": f"dev-{self.seq}", "name": name, "pubkey": "OLD=",
             "ipv4_address": f"10.64.0.{self.seq}/32",
             "ipv6_address": f"fc00:bbbb:bbbb:bb01::{self.seq}/128",
             "created": created}
        self.devices.append(d)
        return d


M = Mock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj, chunked=False):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(body), 137):
                part = body[i:i + 137]
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _authed(self):
        return self.headers.get("Authorization") == "Bearer test-token"

    def do_POST(self):
        body = self._body()
        if self.path == "/auth/v1/token":
            M.auth_calls += 1
            if body.get("account_number") != GOOD_ACCOUNT:
                return self._send(400, {"code": "INVALID_ACCOUNT", "error": "Bad account number"})
            return self._send(200, {"access_token": "test-token", "expiry": "2099-01-01T00:00:00Z"})
        if self.path == "/accounts/v1/devices":
            if not self._authed():
                return self._send(401, {"code": "UNAUTHORIZED"})
            M.create_calls += 1
            if len(M.devices) >= M.max_devices:
                return self._send(400, {"code": "MAX_DEVICES_REACHED",
                                        "error": "Maximum number of devices reached"})
            d = M.add("Surge Chain", "2026-12-01T12:00:00Z")
            d["pubkey"] = body["pubkey"]
            return self._send(201, d)
        self._send(404, {"code": "NOT_FOUND"})

    def do_GET(self):
        if self.path == "/app/v1/relays":
            return self._send(200, RELAYS, chunked=True)
        if not self._authed():
            return self._send(401, {"code": "UNAUTHORIZED"})
        if self.path == "/accounts/v1/devices":
            out = list(M.devices)
            if M.hide_one and out:
                out = sorted(out, key=lambda d: d["created"])[:-1]
            return self._send(200, out)
        if self.path == "/accounts/v1/accounts/me":
            return self._send(200, {"id": "acc", "max_devices": M.max_devices,
                                    "expiry": "2099-01-01T00:00:00Z"})
        self._send(404, {"code": "NOT_FOUND"})

    def do_DELETE(self):
        if not self._authed():
            return self._send(401, {"code": "UNAUTHORIZED"})
        prefix = "/accounts/v1/devices/"
        if self.path.startswith(prefix):
            did = self.path[len(prefix):]
            hit = [d for d in M.devices if d["id"] == did]
            if not hit:
                return self._send(404, {"code": "DEVICE_NOT_FOUND"})
            M.devices.remove(hit[0])
            M.deleted.append(did)
            return self._send(204, {})
        self._send(404, {"code": "NOT_FOUND"})

    def do_PUT(self):
        if not self._authed():
            return self._send(401, {"code": "UNAUTHORIZED"})
        body = self._body()
        if self.path.endswith("/pubkey"):
            did = self.path.split("/")[4]
            hit = [d for d in M.devices if d["id"] == did]
            if not hit:
                return self._send(404, {"code": "DEVICE_NOT_FOUND"})
            hit[0]["pubkey"] = body["pubkey"]
            M.replaced.append(did)
            return self._send(200, hit[0])
        self._send(404, {"code": "NOT_FOUND"})


srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
sc.MULLVAD_API = f"http://127.0.0.1:{srv.server_address[1]}"


def quiet(fn, *a, **kw):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return fn(*a, **kw)


def expect_exit(fn, *a, **kw):
    err = io.StringIO()
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            fn(*a, **kw)
    except SystemExit:
        return err.getvalue()
    return None


# ── auth ────────────────────────────────────────────────────────────────
msg = expect_exit(lambda: sc.Mullvad("0000000000000000").devices())
check("bad account number is reported clearly",
      bool(msg) and "rejected that account number" in msg, True)

mv = sc.Mullvad(GOOD_ACCOUNT)
check("token minted", mv.token(), "test-token")
quiet(mv.devices)
quiet(mv.me)
check("token is cached (one auth call)", M.auth_calls >= 1 and mv._token == "test-token", True)
auth_before = M.auth_calls
quiet(mv.devices)
check("no re-auth on later calls", M.auth_calls, auth_before)

check("whitespace in account number is stripped",
      sc.Mullvad("1234 5678 9012 3456").account, GOOD_ACCOUNT)

# ── relay list over chunked encoding ────────────────────────────────────
data = quiet(mv.relays)
check("chunked relay list decodes", data, RELAYS)
check("pick_relay works on the mock list",
      quiet(sc.pick_relay, data, "Norway/Oslo", __import__("random").Random(1))["hostname"],
      "no-osl-wg-001")

# ── device registration with free slots ─────────────────────────────────
M.__init__()
M.add("iPhone", "2026-01-01T00:00:00Z")
reg = quiet(sc.register_device, mv)
check("no eviction when a slot is free", M.deleted, [])
check("device pubkey registered", reg["device"]["pubkey"], reg["public_key"])
check("private key matches the public key",
      sc.b64(sc.x25519(sc.unb64(reg["private_key"]), BASEPOINT)), reg["public_key"])
check("tunnel addresses returned", reg["device"]["ipv4_address"].endswith("/32"), True)

# ── the 5-device cap: newest goes first ─────────────────────────────────
M.__init__()
oldest = M.add("MacBook", "2026-01-01T00:00:00Z")
M.add("iPad", "2026-02-01T00:00:00Z")
M.add("Router", "2026-03-01T00:00:00Z")
M.add("Linux", "2026-04-01T00:00:00Z")
newest = M.add("Phone-new", "2026-11-30T00:00:00Z")
reg = quiet(sc.register_device, mv)
check("exactly one device evicted", len(M.deleted), 1)
check("the NEWEST device was evicted", M.deleted, [newest["id"]])
check("the oldest device survived", oldest["id"] in [d["id"] for d in M.devices], True)
check("still 5 devices after registration", len(M.devices), 5)
check("new device is ours", reg["device"]["pubkey"], reg["public_key"])

# ── stale device list: API refuses, we evict one more and retry ─────────
M.__init__()
for i in range(5):
    M.add(f"dev{i}", f"2026-0{i+1}-01T00:00:00Z")
M.hide_one = True                      # GET reports 4, server really holds 5
before = M.create_calls
reg = quiet(sc.register_device, mv)
check("create retried after MAX_DEVICES_REACHED", M.create_calls - before, 2)
check("one more device evicted after the refusal", len(M.deleted), 1)
check("registration eventually succeeded", reg["device"]["pubkey"], reg["public_key"])

# ── key reuse instead of a new slot ─────────────────────────────────────
M.__init__()
for i in range(5):
    M.add(f"dev{i}", f"2026-0{i+1}-01T00:00:00Z")
target = M.devices[2]
target["name"] = "Surge Chain"
reg = quiet(sc.register_device, mv, reuse_name="Surge Chain")
check("reuse rotates the key, evicts nothing", M.deleted, [])
check("reuse PUT to the right device", M.replaced, [target["id"]])
check("reuse returns the same tunnel IP", reg["device"]["id"], target["id"])
check("reuse key pair is consistent",
      sc.b64(sc.x25519(sc.unb64(reg["private_key"]), BASEPOINT)), reg["public_key"])

# ── interactive eviction (--ask) ────────────────────────────────────────
M.__init__()
for i in range(5):
    M.add(f"dev{i}", f"2026-0{i+1}-01T00:00:00Z")
real_input = builtins.input
builtins.input = lambda *a: "n"
msg = expect_exit(sc.register_device, mv, assume_yes=False)
builtins.input = real_input
check("answering 'n' aborts", bool(msg) and "aborted" in msg, True)
check("nothing deleted after 'n'", M.deleted, [])
builtins.input = lambda *a: "y"
reg = quiet(sc.register_device, mv, assume_yes=False)
builtins.input = real_input
check("answering 'y' evicts the newest", M.deleted, ["dev-5"])

# ── error bodies survive ────────────────────────────────────────────────
try:
    sc.http_json("GET", sc.MULLVAD_API + "/accounts/v1/nope",
                 headers={"Authorization": "Bearer test-token"})
    check("HTTP error raised", False, True)
except sc.HTTPError as exc:
    check("HTTP error carries status", exc.status, 404)
    check("HTTP error carries the API code", "NOT_FOUND" in exc.body, True)

srv.shutdown()
print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
