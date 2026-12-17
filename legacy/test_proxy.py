#!/usr/bin/env python3
"""--api-proxy paths (SOCKS5 + HTTP CONNECT) and the NodeMaven SOCKS5 check,
exercised against mock proxies and a mock TLS origin. Nothing leaves localhost.
"""
import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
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


TMP = tempfile.mkdtemp(prefix="surgechain-proxytest-")
CERT, KEY = os.path.join(TMP, "cert.pem"), os.path.join(TMP, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", KEY, "-out", CERT, "-days", "2",
                "-subj", "/CN=ipinfo.io",
                "-addext", "subjectAltName=DNS:ipinfo.io",
                "-addext", "basicConstraints=critical,CA:TRUE"],
               check=True, capture_output=True)
os.environ["SSL_CERT_FILE"] = CERT          # trusted by ssl.create_default_context()

GEO = {"ip": "45.83.220.1", "country": "NO", "region": "Oslo", "city": "Oslo",
       "org": "AS61272 NodeMaven Residential"}


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        self.do_GET()

    def do_GET(self):
        if self.path == "/json":
            body = json.dumps(GEO).encode()
        elif self.path == "/chunked":
            payload = json.dumps({"chunked": True}).encode()
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"%x\r\n" % len(payload) + payload + b"\r\n0\r\n\r\n")
            return
        else:
            body = json.dumps({"pong": True, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


plain = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
threading.Thread(target=plain.serve_forever, daemon=True).start()
PLAIN_PORT = plain.server_address[1]

tls = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, daemon=True).start()
TLS_PORT = tls.server_address[1]


def pipe(a, b):
    def run(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    threading.Thread(target=run, args=(a, b), daemon=True).start()
    threading.Thread(target=run, args=(b, a), daemon=True).start()


class SocksMock:
    """SOCKS5 with mandatory username/password auth."""

    def __init__(self, user="u", password="p"):
        self.user, self.password = user, password
        self.refuse_auth = False
        self.refuse_connect = False
        self.seen = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            rd = sc._Reader(c)
            ver, n = rd.exact(2)
            methods = rd.exact(n)
            if ver != 5 or 2 not in methods:
                c.sendall(b"\x05\xff")
                return
            c.sendall(b"\x05\x02")
            rd.exact(1)
            ulen = rd.exact(1)[0]
            user = rd.exact(ulen).decode()
            plen = rd.exact(1)[0]
            pwd = rd.exact(plen).decode()
            if self.refuse_auth or (user, pwd) != (self.user, self.password):
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
            head = rd.exact(4)
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(rd.exact(4))
            elif atyp == 3:
                host = rd.exact(rd.exact(1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, rd.exact(16))
            port = struct.unpack(">H", rd.exact(2))[0]
            self.seen.append((host, port, user))
            if self.refuse_connect:
                c.sendall(b"\x05\x02\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                return
            upstream = socket.create_connection(
                ("127.0.0.1", TLS_PORT if port == 443 else PLAIN_PORT), 5)
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
            if rd.buf:
                upstream.sendall(rd.buf)
            pipe(c, upstream)
        except (OSError, ConnectionError):
            try:
                c.close()
            except OSError:
                pass


class ConnectMock:
    """HTTP CONNECT proxy requiring Basic proxy auth."""

    def __init__(self, user="u", password="p"):
        self.user, self.password = user, password
        self.refuse = False
        self.seen = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            rd = sc._Reader(c)
            line = rd.line().decode()
            hdrs = {}
            while True:
                h = rd.line()
                if not h:
                    break
                k, _, v = h.decode().partition(":")
                hdrs[k.strip().lower()] = v.strip()
            target = line.split(" ")[1]
            self.seen.append((target, hdrs.get("proxy-authorization")))
            if self.refuse:
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            want = "Basic " + base64.b64encode(
                f"{self.user}:{self.password}".encode()).decode()
            if hdrs.get("proxy-authorization") != want:
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                          b"Content-Length: 0\r\n\r\n")
                return
            upstream = socket.create_connection(("127.0.0.1", PLAIN_PORT), 5)
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if rd.buf:
                upstream.sendall(rd.buf)
            pipe(c, upstream)
        except (OSError, ConnectionError):
            try:
                c.close()
            except OSError:
                pass


socks = SocksMock()
connect = ConnectMock()

# ── SOCKS5 ──────────────────────────────────────────────────────────────
url = "http://api.mullvad.test/auth/v1/token"
res = sc.http_json("POST", url, body={"account_number": "1"},
                   proxy=f"socks5://u:p@127.0.0.1:{socks.port}")
check("http_json through SOCKS5", res, {"pong": True, "path": "/auth/v1/token"})
check("SOCKS5 CONNECT used the real host/port", socks.seen[-1][:2],
      ("api.mullvad.test", 80))
check("SOCKS5 credentials forwarded", socks.seen[-1][2], "u")

res = sc.http_json("GET", "http://api.mullvad.test/chunked",
                   proxy=f"socks5://u:p@127.0.0.1:{socks.port}")
check("chunked response through SOCKS5", res, {"chunked": True})

try:
    sc.http_json("GET", url, proxy=f"socks5://u:WRONG@127.0.0.1:{socks.port}")
    check("bad SOCKS5 password raises", False, True)
except ConnectionError as exc:
    check("bad SOCKS5 password raises", "authentication failed" in str(exc), True)

socks.refuse_connect = True
try:
    sc.http_json("GET", url, proxy=f"socks5://u:p@127.0.0.1:{socks.port}")
    check("refused CONNECT raises", False, True)
except ConnectionError as exc:
    check("refused CONNECT raises", "code 2" in str(exc), True)
socks.refuse_connect = False

# ── HTTP CONNECT ────────────────────────────────────────────────────────
res = sc.http_json("GET", url, proxy=f"http://u:p@127.0.0.1:{connect.port}")
check("http_json through HTTP CONNECT", res, {"pong": True, "path": "/auth/v1/token"})
check("CONNECT target is host:port", connect.seen[-1][0], "api.mullvad.test:80")
check("Proxy-Authorization sent", connect.seen[-1][1].startswith("Basic "), True)

res = sc.http_json("GET", url, proxy=f"u:p@127.0.0.1:{connect.port}")
check("scheme-less --api-proxy defaults to http", res["pong"], True)

connect.refuse = True
try:
    sc.http_json("GET", url, proxy=f"http://u:p@127.0.0.1:{connect.port}")
    check("CONNECT 502 raises", False, True)
except ConnectionError as exc:
    check("CONNECT 502 raises", "502" in str(exc), True)
connect.refuse = False

try:
    sc.http_json("GET", url, proxy=f"ftp://127.0.0.1:{connect.port}")
    check("unsupported proxy scheme rejected", False, True)
except ValueError as exc:
    check("unsupported proxy scheme rejected", "unsupported proxy scheme" in str(exc), True)

# ── NodeMaven check: SOCKS5 auth + CONNECT + TLS + JSON ─────────────────
NM_USER = "user@example.com-country-no-sid-abc1234567890-filter-medium"
socks.user, socks.password = NM_USER, "test-password"
res = sc.check_nodemaven(NM_USER, "test-password", "127.0.0.1", socks.port, timeout=15)
check("NodeMaven check succeeds", res["ok"], True)
check("exit IP parsed", res["ip"], GEO["ip"])
check("geo detail parsed", res["detail"], "NO Oslo Oslo · AS61272 NodeMaven Residential")
check("NodeMaven check targeted ipinfo.io:443", socks.seen[-1][:2], ("ipinfo.io", 443))
check("username passed to SOCKS5 auth", socks.seen[-1][2],
      NM_USER)

socks.refuse_auth = True
res = sc.check_nodemaven("bad", "creds", "127.0.0.1", socks.port, timeout=15)
check("rejected credentials reported", res["detail"],
      "authentication rejected — check username/password")
socks.refuse_auth = False

socks.refuse_connect = True
res = sc.check_nodemaven(NM_USER, "test-password", "127.0.0.1", socks.port, timeout=15)
check("no inventory for the location reported",
      "no inventory" in (res["detail"] or ""), True)
socks.refuse_connect = False

plain.shutdown()
tls.shutdown()
print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
