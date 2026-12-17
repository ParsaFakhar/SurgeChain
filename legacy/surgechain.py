#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
surgechain.py — build a Surge (macOS) profile that chains

    Chrome ──► NodeMaven residential SOCKS5 ──► Mullvad WireGuard ──► internet

with the WireGuard tunnel carried inside a plain TCP connection, so it survives
networks that block/throttle UDP or block Mullvad's WireGuard UDP ports.

WHY THIS WORKS
--------------
Mullvad already runs a `tcp2udp` daemon on every WireGuard relay, listening on
TCP 80, 443 and 5001. It speaks the dead-simple `udp2tcp` protocol:

    [ uint16 big-endian length ][ UDP datagram ]  repeated in both directions

and forwards each decapsulated datagram to the relay's local WireGuard socket.
Surge has no UDP-over-TCP obfuscation option, but it does not need one: we run a
~200 line local shim that owns a loopback UDP socket, and point Surge's
WireGuard `endpoint` at 127.0.0.1:<port>. Surge emits normal WireGuard UDP to
loopback; the shim wraps it in TCP and sends it to the relay. Nothing else in
the chain changes.

    Surge WG ──UDP──► 127.0.0.1:51820 (shim) ──TCP 443──► relay ──UDP──► relay WG

No root, no TUN, no kernel module, no third-party packages: Python 3 stdlib only.

WHAT THE SCRIPT DOES
--------------------
  * mints a fresh X25519 keypair locally (private key never leaves the machine)
  * logs into the Mullvad API with your account number
  * if all 5 device slots are taken, deletes the NEWEST device to free one
  * registers the pubkey, reads back the assigned tunnel IPv4/IPv6
  * picks a relay (country/city/hostname), fetches its pubkey + address
  * builds the NodeMaven username from "Norway" or "Norway/Oslo" etc.
  * rewrites your Surge .conf in place (timestamped backup kept)
  * installs/starts the TCP shim as a LaunchAgent
  * verifies the whole path with a real WireGuard handshake + DNS round-trip

USAGE
-----
  python3 surgechain.py setup \
      --mullvad-account 1234567890123456 \
      --nm-user 'user@example.com' --nm-pass 'test-password' \
      --location 'Norway/Oslo' \
      --conf ~/Library/Application\\ Support/Surge/Profiles/Test.conf \
      --install-service

  python3 surgechain.py setup --conf Test.conf     # asks for whatever is missing
                                                   # (account, user, pass, country)

  python3 surgechain.py rotate            # new residential IP, same everything
  python3 surgechain.py relay --mullvad-location 'Sweden/Gothenburg'
  python3 surgechain.py verify            # handshake + DNS + proxy checks
  python3 surgechain.py devices           # list Mullvad device slots
  python3 surgechain.py locations         # what you can target
  python3 surgechain.py service status|start|stop|restart|install|uninstall
  python3 surgechain.py bridge            # run the shim in the foreground

Everything is stdlib. Run `python3 surgechain.py <cmd> --help` for all flags.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"

MULLVAD_API = "https://api.mullvad.net"
NODEMAVEN_HOST = "gate.nodemaven.com"
NODEMAVEN_SOCKS_PORT = 1080
UDP2TCP_PORTS = (443, 80, 5001)          # Mullvad's tcp2udp listeners
DEFAULT_LOCAL_UDP = 51820                # loopback port Surge's WG talks to
WG_DNS = "10.64.0.1"
MAX_DEVICES_FALLBACK = 5

STATE_DIR_DEFAULT = Path.home() / ".surgechain"
PLIST_LABEL = "net.surgechain.udp2tcp"


def log(msg: str = "", *, err: bool = False) -> None:
    stream = sys.stderr if err else sys.stdout
    print(msg, file=stream, flush=True)


def die(msg: str, code: int = 1):
    log(f"error: {msg}", err=True)
    raise SystemExit(code)


def now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


# ═══════════════════════════════════════════════════════════════════════════
# 1. Crypto primitives (stdlib only) — X25519, ChaCha20-Poly1305, BLAKE2s
#    Needed to speak a real WireGuard handshake during `verify`.
# ═══════════════════════════════════════════════════════════════════════════

_P = 2 ** 255 - 19
_A24 = 121665


def _cswap(swap: int, a: int, b: int):
    dummy = swap * (a ^ b)
    return a ^ dummy, b ^ dummy


def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 X25519."""
    if len(scalar) != 32 or len(u_bytes) != 32:
        raise ValueError("x25519 expects 32-byte inputs")
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= ~(1 << 255)
    k |= 1 << 254
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = pow(da + cb, 2, _P)
        z3 = x1 * pow(da - cb, 2, _P) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    out = x2 * pow(z2, _P - 2, _P) % _P
    return out.to_bytes(32, "little")


_X25519_BASE = (9).to_bytes(32, "little")


def wg_keypair() -> tuple[bytes, bytes]:
    priv = secrets.token_bytes(32)
    return priv, x25519(priv, _X25519_BASE)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text.strip())


def _rotl32(v: int, n: int) -> int:
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += list(struct.unpack("<8I", key))
    state += [counter & 0xFFFFFFFF]
    state += list(struct.unpack("<3I", nonce))
    x = state[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF
            x[d] = _rotl32(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF
            x[b] = _rotl32(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF
            x[d] = _rotl32(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF
            x[b] = _rotl32(x[b] ^ x[c], 7)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(x, state)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def _poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(n: int) -> bytes:
    return b"\x00" * ((-n) % 16)


def aead_encrypt(key: bytes, counter: int, plain: bytes, aad: bytes) -> bytes:
    """RFC 8439 ChaCha20-Poly1305, 96-bit nonce = 4 zero bytes || u64 LE counter."""
    nonce = b"\x00" * 4 + struct.pack("<Q", counter)
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, plain)
    mac_data = aad + _pad16(len(aad)) + ct + _pad16(len(ct))
    mac_data += struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ct))
    return ct + _poly1305(otk, mac_data)


def aead_decrypt(key: bytes, counter: int, ct: bytes, aad: bytes) -> bytes:
    if len(ct) < 16:
        raise ValueError("ciphertext too short")
    body, tag = ct[:-16], ct[-16:]
    nonce = b"\x00" * 4 + struct.pack("<Q", counter)
    otk = _chacha_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(len(aad)) + body + _pad16(len(body))
    mac_data += struct.pack("<Q", len(aad)) + struct.pack("<Q", len(body))
    if not hmac.compare_digest(_poly1305(otk, mac_data), tag):
        raise ValueError("AEAD authentication failed")
    return chacha20_xor(key, 1, nonce, body)


def blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def kdf(key: bytes, inp: bytes, n: int) -> list[bytes]:
    """WireGuard's KDF_n (HMAC-BLAKE2s based HKDF)."""
    t0 = hmac_blake2s(key, inp)
    out = []
    prev = b""
    for i in range(1, n + 1):
        prev = hmac_blake2s(t0, prev + bytes([i]))
        out.append(prev)
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 2. WireGuard handshake / transport probe
# ═══════════════════════════════════════════════════════════════════════════

WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_MAC1_LABEL = b"mac1----"
TAI64N_BASE = 0x400000000000000A


def tai64n() -> bytes:
    t = time.time()
    secs = TAI64N_BASE + int(t)
    nanos = int((t - int(t)) * 1e9)
    return struct.pack(">QI", secs, nanos)


class WGInitiator:
    """Builds a WireGuard handshake initiation and consumes the response.

    Only used by `verify` — Surge runs the real tunnel. Doing it ourselves means
    we can prove the TCP path and the Mullvad key are good *before* blaming Surge.
    """

    def __init__(self, static_priv: bytes, peer_pub: bytes):
        self.static_priv = static_priv
        self.static_pub = x25519(static_priv, _X25519_BASE)
        self.peer_pub = peer_pub
        self.sender = struct.unpack("<I", secrets.token_bytes(4))[0]
        self.eph_priv, self.eph_pub = wg_keypair()
        self.send_key = self.recv_key = None
        self.remote_index = None

    def initiation(self) -> bytes:
        c = blake2s(WG_CONSTRUCTION)
        h = blake2s(c + WG_IDENTIFIER)
        h = blake2s(h + self.peer_pub)

        msg = bytearray()
        msg += struct.pack("<I", 1)                       # type 1 + 3 reserved
        msg += struct.pack("<I", self.sender)
        msg += self.eph_pub

        c = kdf(c, self.eph_pub, 1)[0]
        h = blake2s(h + self.eph_pub)

        c, k = kdf(c, x25519(self.eph_priv, self.peer_pub), 2)
        enc_static = aead_encrypt(k, 0, self.static_pub, h)
        msg += enc_static
        h = blake2s(h + enc_static)

        c, k = kdf(c, x25519(self.static_priv, self.peer_pub), 2)
        enc_ts = aead_encrypt(k, 0, tai64n(), h)
        msg += enc_ts
        h = blake2s(h + enc_ts)

        mac1_key = blake2s(WG_MAC1_LABEL + self.peer_pub)
        msg += hashlib.blake2s(bytes(msg), key=mac1_key, digest_size=16).digest()
        msg += b"\x00" * 16                               # mac2 (no cookie)
        self._c, self._h = c, h
        assert len(msg) == 148, len(msg)
        return bytes(msg)

    def consume_response(self, pkt: bytes) -> bool:
        if len(pkt) != 92 or pkt[0] != 2:
            return False
        receiver = struct.unpack("<I", pkt[8:12])[0]
        if receiver != self.sender:
            return False
        peer_eph = pkt[12:44]
        enc_empty = pkt[44:60]
        c, h = self._c, self._h
        c = kdf(c, peer_eph, 1)[0]
        h = blake2s(h + peer_eph)
        c = kdf(c, x25519(self.eph_priv, peer_eph), 1)[0]
        c = kdf(c, x25519(self.static_priv, peer_eph), 1)[0]
        c, tau, k = kdf(c, b"\x00" * 32, 3)
        h = blake2s(h + tau)
        try:
            aead_decrypt(k, 0, enc_empty, h)              # must be empty + valid tag
        except ValueError:
            return False
        h = blake2s(h + enc_empty)
        self.send_key, self.recv_key = kdf(c, b"", 2)
        self.remote_index = struct.unpack("<I", pkt[4:8])[0]
        self._h = h
        return True

    def transport(self, inner_ip_packet: bytes, counter: int = 0) -> bytes:
        hdr = struct.pack("<I", 4) + struct.pack("<I", self.remote_index)
        hdr += struct.pack("<Q", counter)
        return hdr + aead_encrypt(self.send_key, counter, inner_ip_packet, b"")

    def open_transport(self, pkt: bytes) -> bytes | None:
        if len(pkt) < 32 or pkt[0] != 4:
            return None
        counter = struct.unpack("<Q", pkt[8:16])[0]
        try:
            return aead_decrypt(self.recv_key, counter, pkt[16:], b"")
        except ValueError:
            return None


def _ip_checksum(hdr: bytes) -> int:
    total = 0
    for i in range(0, len(hdr), 2):
        total += (hdr[i] << 8) + hdr[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_dns_query(src_ip: str, dst_ip: str, name: str = "mullvad.net") -> tuple[bytes, int]:
    ident = secrets.token_bytes(2)
    flags = b"\x01\x00"                                   # standard query, RD
    counts = struct.pack(">HHHH", 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    question = qname + struct.pack(">HH", 1, 1)           # A, IN
    dns = ident + flags + counts + question

    udp = struct.pack(">HHHH", 5353, 53, 8 + len(dns), 0) + dns
    total_len = 20 + len(udp)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, total_len,
                     struct.unpack(">H", ident)[0], 0, 64, 17, 0)
    ip += socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
    csum = _ip_checksum(ip)
    ip = ip[:10] + struct.pack(">H", csum) + ip[12:]
    return ip + udp, struct.unpack(">H", ident)[0]


def parse_dns_answer(inner: bytes, expect_id: int) -> str | None:
    if len(inner) < 20 or inner[0] >> 4 != 4:
        return None
    ihl = (inner[0] & 0x0F) * 4
    if inner[9] != 17:
        return None
    udp = inner[ihl:]
    if len(udp) < 8:
        return None
    dns = udp[8:]
    if len(dns) < 12 or dns[:2] != struct.pack(">H", expect_id):
        return None
    ancount = struct.unpack(">H", dns[6:8])[0]
    if ancount == 0:
        return "no-answer"
    # skip question
    i = 12
    while i < len(dns) and dns[i] != 0:
        i += dns[i] + 1
    i += 5
    for _ in range(ancount):
        if i >= len(dns):
            break
        if (dns[i] & 0xC0) == 0xC0:
            i += 2
        else:
            while i < len(dns) and dns[i] != 0:
                i += dns[i] + 1
            i += 1
        if i + 10 > len(dns):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", dns[i:i + 10])
        i += 10
        rdata = dns[i:i + rdlen]
        i += rdlen
        if rtype == 1 and rdlen == 4:
            return socket.inet_ntoa(rdata)
    return "no-a-record"


def probe_wireguard(listen_host: str, listen_port: int, static_priv: bytes,
                    peer_pub: bytes, self_ip: str, timeout: float = 8.0,
                    want_data: bool = True) -> dict:
    """Send a real handshake to the shim's UDP socket and report what came back."""
    result = {"handshake": False, "dns": None, "rtt_ms": None, "error": None}
    ini = WGInitiator(static_priv, peer_pub)
    pkt = ini.initiation()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.time()
        s.sendto(pkt, (listen_host, listen_port))
        deadline = t0 + timeout
        while time.time() < deadline:
            try:
                data, _ = s.recvfrom(65535)
            except socket.timeout:
                break
            if len(data) == 92 and data[0] == 2 and ini.consume_response(data):
                result["handshake"] = True
                result["rtt_ms"] = round((time.time() - t0) * 1000, 1)
                if not want_data:
                    return result
                query, qid = build_dns_query(self_ip, WG_DNS)
                s.sendto(ini.transport(query, 0), (listen_host, listen_port))
                t1 = time.time()
                while time.time() < t1 + timeout:
                    try:
                        data, _ = s.recvfrom(65535)
                    except socket.timeout:
                        break
                    inner = ini.open_transport(data)
                    if inner:
                        ans = parse_dns_answer(inner, qid)
                        if ans:
                            result["dns"] = ans
                            return result
                result["error"] = "handshake OK but no DNS reply through the tunnel"
                return result
            if len(data) == 92 and data[0] == 2:
                result["error"] = "handshake response failed authentication"
                return result
        if not result["handshake"] and not result["error"]:
            result["error"] = "no handshake response (TCP path blocked, wrong port, or key not registered)"
    except OSError as exc:
        result["error"] = f"socket error: {exc}"
    finally:
        s.close()
    return result


# ═══════════════════════════════════════════════════════════════════════════
# 3. Minimal HTTP client with HTTP-CONNECT / SOCKS5 proxy support
#    (the Mullvad API may itself be blocked where you are)
# ═══════════════════════════════════════════════════════════════════════════

class HTTPError(Exception):
    def __init__(self, status: int, body: str, url: str):
        super().__init__(f"HTTP {status} for {url}: {body[:400]}")
        self.status = status
        self.body = body


class _Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed by peer")
        self.buf += chunk

    def line(self) -> bytes:
        while b"\r\n" not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _socks5_connect(host: str, port: int, proxy, timeout: float) -> socket.socket:
    s = socket.create_connection((proxy.hostname, proxy.port or 1080), timeout)
    s.settimeout(timeout)
    methods = [0x00]
    if proxy.username:
        methods.append(0x02)
    s.sendall(bytes([0x05, len(methods)] + methods))
    resp = _Reader(s).exact(2)
    if resp[0] != 0x05:
        raise ConnectionError("not a SOCKS5 proxy")
    if resp[1] == 0x02:
        user = (proxy.username or "").encode()
        pwd = (proxy.password or "").encode()
        s.sendall(bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd)
        if _Reader(s).exact(2)[1] != 0x00:
            raise ConnectionError("SOCKS5 authentication failed")
    elif resp[1] != 0x00:
        raise ConnectionError("SOCKS5 proxy refused our auth methods")
    try:
        addr = socket.inet_aton(host)
        req = b"\x05\x01\x00\x01" + addr
    except OSError:
        hb = host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
    s.sendall(req + struct.pack(">H", port))
    rd = _Reader(s)
    head = rd.exact(4)
    if head[1] != 0x00:
        raise ConnectionError(f"SOCKS5 CONNECT failed, code {head[1]}")
    atyp = head[3]
    if atyp == 1:
        rd.exact(4)
    elif atyp == 3:
        rd.exact(rd.exact(1)[0])
    elif atyp == 4:
        rd.exact(16)
    rd.exact(2)
    return s


def _tunnel_connect(host: str, port: int, proxy_url: str | None, timeout: float) -> socket.socket:
    if not proxy_url:
        return socket.create_connection((host, port), timeout)
    from urllib.parse import urlparse
    proxy = urlparse(proxy_url if "://" in proxy_url else "http://" + proxy_url)
    scheme = (proxy.scheme or "http").lower()
    if scheme in ("socks5", "socks5h", "socks"):
        return _socks5_connect(host, port, proxy, timeout)
    if scheme in ("http", "https"):
        s = socket.create_connection((proxy.hostname, proxy.port or 8080), timeout)
        s.settimeout(timeout)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        if proxy.username:
            token = base64.b64encode(
                f"{proxy.username}:{proxy.password or ''}".encode()).decode()
            req += f"Proxy-Authorization: Basic {token}\r\n"
        req += "\r\n"
        s.sendall(req.encode())
        rd = _Reader(s)
        status = rd.line()
        if b" 200 " not in status:
            raise ConnectionError(f"proxy CONNECT failed: {status.decode(errors='replace')}")
        while rd.line():
            pass
        return s
    raise ValueError(f"unsupported proxy scheme: {scheme}")


def http_json(method: str, url: str, *, body=None, headers=None,
              proxy: str | None = None, timeout: float = 30.0, raw: bool = False):
    from urllib.parse import urlparse
    u = urlparse(url)
    host = u.hostname
    port = u.port or (443 if u.scheme == "https" else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    payload = None
    hdrs = {"Host": host, "User-Agent": f"surgechain/{VERSION}",
            "Accept": "application/json", "Connection": "close"}
    if body is not None:
        payload = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(payload))
    hdrs.update(headers or {})

    sock = _tunnel_connect(host, port, proxy, timeout)
    try:
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        req = f"{method} {path} HTTP/1.1\r\n"
        req += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        sock.sendall(req.encode() + (payload or b""))
        rd = _Reader(sock)
        status_line = rd.line().decode(errors="replace")
        parts = status_line.split(" ", 2)
        status = int(parts[1])
        resp_headers = {}
        while True:
            line = rd.line()
            if not line:
                break
            k, _, v = line.decode(errors="replace").partition(":")
            resp_headers[k.strip().lower()] = v.strip()
        if resp_headers.get("transfer-encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(rd.line().split(b";")[0], 16)
                if size == 0:
                    rd.line()
                    break
                chunks.append(rd.exact(size))
                rd.exact(2)
            data = b"".join(chunks)
        elif "content-length" in resp_headers:
            data = rd.exact(int(resp_headers["content-length"]))
        else:
            data = rd.buf
            while True:
                try:
                    chunk = sock.recv(65536)
                except (socket.timeout, ConnectionError):
                    break
                if not chunk:
                    break
                data += chunk
    finally:
        try:
            sock.close()
        except OSError:
            pass
    text = data.decode(errors="replace")
    if status >= 400:
        raise HTTPError(status, text, url)
    if raw:
        return text
    return json.loads(text) if text.strip() else None


# ═══════════════════════════════════════════════════════════════════════════
# 4. Mullvad account / device / relay API
# ═══════════════════════════════════════════════════════════════════════════

class Mullvad:
    def __init__(self, account: str | None, proxy: str | None = None, timeout: float = 30.0):
        self.account = re.sub(r"\s+", "", account or "")
        self.proxy = proxy
        self.timeout = timeout
        self._token = None

    def _req(self, method, path, body=None, auth=False):
        headers = {}
        if auth:
            headers["Authorization"] = f"Bearer {self.token()}"
        return http_json(method, MULLVAD_API + path, body=body, headers=headers,
                         proxy=self.proxy, timeout=self.timeout)

    def token(self) -> str:
        if self._token:
            return self._token
        if not self.account:
            die("no Mullvad account number (use --mullvad-account or MULLVAD_ACCOUNT)")
        try:
            res = self._req("POST", "/auth/v1/token", {"account_number": self.account})
        except HTTPError as exc:
            if exc.status in (400, 401, 403):
                die("Mullvad rejected that account number — check the 16 digits")
            raise
        self._token = res["access_token"]
        return self._token

    def me(self):
        try:
            return self._req("GET", "/accounts/v1/accounts/me", auth=True)
        except HTTPError:
            return {}

    def devices(self) -> list[dict]:
        return self._req("GET", "/accounts/v1/devices", auth=True) or []

    def create_device(self, pubkey: str) -> dict:
        return self._req("POST", "/accounts/v1/devices",
                         {"pubkey": pubkey, "hijack_dns": False}, auth=True)

    def delete_device(self, device_id: str):
        return self._req("DELETE", f"/accounts/v1/devices/{device_id}", auth=True)

    def replace_key(self, device_id: str, pubkey: str) -> dict:
        return self._req("PUT", f"/accounts/v1/devices/{device_id}/pubkey",
                         {"pubkey": pubkey}, auth=True)

    def relays(self) -> dict:
        return http_json("GET", MULLVAD_API + "/app/v1/relays",
                         proxy=self.proxy, timeout=self.timeout)


def evict_newest(mv: Mullvad, devices: list[dict], limit: int, assume_yes: bool) -> list[dict]:
    """Free a slot by deleting the most recently created device."""
    while len(devices) >= limit:
        newest = max(devices, key=lambda d: d.get("created") or "")
        log(f"  ! all {limit} device slots used — evicting newest: "
            f"{newest.get('name', '?')} (created {newest.get('created', '?')})")
        if not assume_yes:
            answer = input("    delete this device? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                die("aborted; free a slot yourself or pass --yes")
        mv.delete_device(newest["id"])
        devices = [d for d in devices if d["id"] != newest["id"]]
    return devices


def register_device(mv: Mullvad, assume_yes: bool = True,
                    reuse_name: str | None = None) -> dict:
    """Mint a keypair, free a slot if needed, register it, return everything."""
    devices = mv.devices()
    me = mv.me()
    limit = int(me.get("max_devices") or me.get("device_limit") or MAX_DEVICES_FALLBACK)
    log(f"  Mullvad device slots: {len(devices)}/{limit}")

    if reuse_name:
        match = [d for d in devices if d.get("name") == reuse_name]
        if match:
            priv, pub = wg_keypair()
            dev = mv.replace_key(match[0]["id"], b64(pub))
            log(f"  rotated key on existing device '{reuse_name}'")
            return {"private_key": b64(priv), "public_key": b64(pub), "device": dev}

    devices = evict_newest(mv, devices, limit, assume_yes)
    priv, pub = wg_keypair()
    try:
        dev = mv.create_device(b64(pub))
    except HTTPError as exc:
        if exc.status in (400, 409, 429):
            log("  ! API still says no room — re-reading the device list")
            devices = mv.devices()          # the list we had may have been stale
            if not devices:
                raise
            evict_newest(mv, devices, max(1, len(devices)), assume_yes)
            dev = mv.create_device(b64(pub))
        else:
            raise
    log(f"  registered device '{dev.get('name', '?')}' → {dev.get('ipv4_address')}")
    return {"private_key": b64(priv), "public_key": b64(pub), "device": dev}


def pick_relay(relay_data: dict, want: str | None, rng: random.Random) -> dict:
    """want: 'Norway', 'Norway/Oslo', 'no-osl', 'no-osl-wg-001', or None/any."""
    relays = [r for r in relay_data["wireguard"]["relays"] if r.get("active")]
    locations = relay_data["locations"]
    if not relays:
        die("Mullvad returned no active WireGuard relays")
    if not want or want.lower() in ("any", "auto", "*"):
        pool = relays
    else:
        needle = want.strip()
        exact = [r for r in relays if r["hostname"].lower() == needle.lower()]
        if exact:
            pool = exact
        elif re.fullmatch(r"[a-z]{2}-[a-z]{2,4}", needle.lower()):
            pool = [r for r in relays if r["location"].lower() == needle.lower()]
            if not pool:
                pool = [r for r in relays
                        if r["location"].lower().startswith(needle.lower()[:2] + "-")]
        else:
            parts = [p.strip() for p in needle.split("/") if p.strip()]
            country = resolve_country(parts[0])
            # Mullvad labels cities like "New York, NY"; match on the leading name.
            # With Country/Region/City, try the city first, then the region.
            candidates = list(reversed(parts[1:]))
            codes = set()
            for city in candidates:
                want = slug(city).replace("_", "")
                codes = {code for code, loc in locations.items()
                         if code.startswith(country + "-")
                         and slug(loc["city"]).replace("_", "").startswith(want)}
                if codes:
                    break
            if not codes and candidates:
                log(f"  ! Mullvad has no relay in {needle}; falling back to {parts[0]}")
                codes = {c for c in locations if c.startswith(country + "-")}
            if not codes:
                codes = {c for c in locations if c.startswith(country + "-")}
            if not codes:
                log(f"  ! Mullvad has no relay in {parts[0]}; picking any relay")
                codes = set(locations)
            pool = [r for r in relays if r["location"] in codes]
    if not pool:
        pool = relays
    weights = [max(1, int(r.get("weight", 100))) for r in pool]
    return rng.choices(pool, weights=weights, k=1)[0]


# ═══════════════════════════════════════════════════════════════════════════
# 5. NodeMaven username builder
# ═══════════════════════════════════════════════════════════════════════════

COUNTRIES = {
    "afghanistan": "af", "albania": "al", "algeria": "dz", "andorra": "ad", "angola": "ao",
    "argentina": "ar", "armenia": "am", "australia": "au", "austria": "at", "azerbaijan": "az",
    "bahamas": "bs", "bahrain": "bh", "bangladesh": "bd", "barbados": "bb", "belarus": "by",
    "belgium": "be", "belize": "bz", "benin": "bj", "bhutan": "bt", "bolivia": "bo",
    "bosnia": "ba", "bosnia and herzegovina": "ba", "botswana": "bw", "brazil": "br",
    "brunei": "bn", "bulgaria": "bg", "burkina faso": "bf", "burundi": "bi", "cambodia": "kh",
    "cameroon": "cm", "canada": "ca", "cape verde": "cv", "chad": "td", "chile": "cl",
    "china": "cn", "colombia": "co", "comoros": "km", "congo": "cg", "costa rica": "cr",
    "croatia": "hr", "cuba": "cu", "cyprus": "cy", "czechia": "cz", "czech republic": "cz",
    "denmark": "dk", "djibouti": "dj", "dominica": "dm", "dominican republic": "do",
    "ecuador": "ec", "egypt": "eg", "el salvador": "sv", "equatorial guinea": "gq",
    "eritrea": "er", "estonia": "ee", "eswatini": "sz", "ethiopia": "et", "fiji": "fj",
    "finland": "fi", "france": "fr", "gabon": "ga", "gambia": "gm", "georgia": "ge",
    "germany": "de", "ghana": "gh", "greece": "gr", "grenada": "gd", "guatemala": "gt",
    "guinea": "gn", "guyana": "gy", "haiti": "ht", "honduras": "hn", "hong kong": "hk",
    "hungary": "hu", "iceland": "is", "india": "in", "indonesia": "id", "iran": "ir",
    "iraq": "iq", "ireland": "ie", "israel": "il", "italy": "it", "ivory coast": "ci",
    "cote divoire": "ci", "jamaica": "jm", "japan": "jp", "jordan": "jo", "kazakhstan": "kz",
    "kenya": "ke", "kiribati": "ki", "korea": "kr", "south korea": "kr", "kuwait": "kw",
    "kyrgyzstan": "kg", "laos": "la", "latvia": "lv", "lebanon": "lb", "lesotho": "ls",
    "liberia": "lr", "libya": "ly", "liechtenstein": "li", "lithuania": "lt",
    "luxembourg": "lu", "macau": "mo", "macao": "mo", "madagascar": "mg", "malawi": "mw",
    "malaysia": "my", "maldives": "mv", "mali": "ml", "malta": "mt", "mauritania": "mr",
    "mauritius": "mu", "mexico": "mx", "moldova": "md", "monaco": "mc", "mongolia": "mn",
    "montenegro": "me", "morocco": "ma", "mozambique": "mz", "myanmar": "mm", "burma": "mm",
    "namibia": "na", "nepal": "np", "netherlands": "nl", "holland": "nl", "new zealand": "nz",
    "nicaragua": "ni", "niger": "ne", "nigeria": "ng", "north macedonia": "mk",
    "macedonia": "mk", "norway": "no", "oman": "om", "pakistan": "pk", "palau": "pw",
    "palestine": "ps", "panama": "pa", "papua new guinea": "pg", "paraguay": "py",
    "peru": "pe", "philippines": "ph", "poland": "pl", "portugal": "pt", "qatar": "qa",
    "romania": "ro", "russia": "ru", "rwanda": "rw", "saint lucia": "lc", "samoa": "ws",
    "san marino": "sm", "saudi arabia": "sa", "senegal": "sn", "serbia": "rs",
    "seychelles": "sc", "sierra leone": "sl", "singapore": "sg", "slovakia": "sk",
    "slovenia": "si", "solomon islands": "sb", "somalia": "so", "south africa": "za",
    "south sudan": "ss", "spain": "es", "sri lanka": "lk", "sudan": "sd", "suriname": "sr",
    "sweden": "se", "switzerland": "ch", "syria": "sy", "taiwan": "tw", "tajikistan": "tj",
    "tanzania": "tz", "thailand": "th", "timor leste": "tl", "togo": "tg", "tonga": "to",
    "trinidad and tobago": "tt", "tunisia": "tn", "turkey": "tr", "turkiye": "tr",
    "turkmenistan": "tm", "uganda": "ug", "ukraine": "ua", "uae": "ae",
    "united arab emirates": "ae", "uk": "gb", "united kingdom": "gb",
    "great britain": "gb", "britain": "gb", "england": "gb", "scotland": "gb",
    "usa": "us", "us": "us", "united states": "us", "united states of america": "us",
    "america": "us", "uruguay": "uy", "uzbekistan": "uz", "vanuatu": "vu",
    "venezuela": "ve", "vietnam": "vn", "viet nam": "vn", "yemen": "ye", "zambia": "zm",
    "zimbabwe": "zw",
}


def slug(text: str) -> str:
    """NodeMaven location values: lowercase, accents stripped, spaces → '_'."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.strip().lower()
    text = re.sub(r"[\s\-]+", "_", text)
    text = re.sub(r"[^a-z0-9_]", "", text)
    return text.strip("_")


_ISO2 = set(COUNTRIES.values())


def resolve_country(text: str) -> str:
    t = text.strip().lower()
    # aliases first: "uk" is NOT an ISO code (it is "gb"), "usa" -> "us", etc.
    if t in COUNTRIES:
        return COUNTRIES[t]
    t2 = slug(t).replace("_", " ")
    if t2 in COUNTRIES:
        return COUNTRIES[t2]
    if re.fullmatch(r"[a-z]{2}", t) and t in _ISO2:
        return t
    die(f"unknown country '{text}' — use a name like Norway or a 2-letter code like no")


def parse_location(text: str) -> dict:
    """'Norway' | 'Norway/Oslo' | 'US/California/Los Angeles' | 'no'."""
    parts = [p.strip() for p in text.split("/") if p.strip()]
    if not parts:
        die("empty location")
    out = {"country": resolve_country(parts[0]), "region": None, "city": None,
           "raw": text}
    if len(parts) == 2:
        out["city"] = slug(parts[1])
    elif len(parts) >= 3:
        out["region"] = slug(parts[1])
        out["city"] = slug(parts[2])
    return out


def new_sid() -> str:
    return secrets.token_hex(7)[:13]        # NodeMaven SIDs are 13 chars


def build_nodemaven_username(base: str, loc: dict, *, sid: str | None,
                             isp: str | None = None, zip_code: str | None = None,
                             filter_mode: str = "medium", speed_fast: bool = False,
                             mobile: bool = False, ipv4_only: bool = False,
                             ttl: int | None = None, norotate: bool = False,
                             rotating: bool = False) -> str:
    """Order matters: country, region, city|zip, isp, type, ipv4, sid, ttl, filter, norotate."""
    base = base.strip()
    # strip any parameters the user pasted in with the dashboard string
    base = re.split(r"-country-|-region-|-city-|-zip-|-isp-|-sid-|-filter-|-type-", base)[0]
    parts = [base, "country", loc["country"]]
    if zip_code:
        parts += ["zip", str(zip_code)]
    else:
        if loc.get("region"):
            parts += ["region", loc["region"]]
        if loc.get("city"):
            parts += ["city", loc["city"]]
    if isp:
        parts += ["isp", slug(isp)]
    if mobile:
        parts += ["type", "mobile"]
    if ipv4_only:
        parts += ["ipv4", "true"]
    if not rotating:
        parts += ["sid", sid or new_sid()]
        if ttl:
            parts += ["ttl", fmt_ttl(ttl)]
    if filter_mode and filter_mode != "none":
        parts += ["filter", filter_mode]
    if speed_fast:
        parts += ["speed", "fast"]
    if norotate and not rotating:
        parts += ["norotate", "true"]
    return "-".join(parts)


def fmt_ttl(seconds: int) -> str:
    seconds = max(60, min(86400, int(seconds)))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    out = ""
    if h:
        out += f"{h}h"
    if m:
        out += f"{m}m"
    if s or not out:
        out += f"{s}s"
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 6. State + Surge config rendering
# ═══════════════════════════════════════════════════════════════════════════

def state_path(state_dir: Path) -> Path:
    return state_dir / "state.json"


def load_state(state_dir: Path) -> dict:
    p = state_path(state_dir)
    if not p.exists():
        die(f"no state at {p} — run `setup` first")
    return json.loads(p.read_text())


def save_state(state_dir: Path, state: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    p = state_path(state_dir)
    p.write_text(json.dumps(state, indent=2))
    os.chmod(p, 0o600)


CONF_TEMPLATE = """\
# ─────────────────────────────────────────────────────────────────────────────
# Generated by surgechain.py {version} on {stamp}
{dryrun_note}# Chain: Chrome → NodeMaven residential ({country_label}) → Mullvad WireGuard → net
# WireGuard is carried over TCP {tcp_port} to {relay_host} ({relay_ip})
# by the local udp2tcp shim on {listen_host}:{listen_port}.
#
# The shim MUST be running:  python3 surgechain.py service start
# Regenerate this file:      python3 surgechain.py setup ...
# ─────────────────────────────────────────────────────────────────────────────

[General]
# NOTE: Surge Mac 6.13.0 removed `loglevel` from profiles — it is ignored and
# dropped on save. Set it in More → Settings → Diagnostic Settings instead.
dns-server = {dns}
ipv6 = false
# Keep the shim's own TCP socket out of the VIF, otherwise it loops forever.
# (tun-excluded-routes only affects the VIF; the IP-CIDR DIRECT rule below
#  covers the same traffic when it arrives through Surge's proxy listener.)
tun-excluded-routes = {relay_ip}/32

[Proxy]
Mullvad = wireguard, section-name=mullvad
{proxy_name} = socks5, {nodemaven_host}, {nodemaven_port}, {nm_username}, {nm_password}, udp-relay=true, underlying-proxy=Mullvad, block-quic=adaptive

[WireGuard mullvad]
private-key = {private_key}
self-ip     = {self_ip}
self-ip-v6  = {self_ip_v6}
dns-server  = {dns}
mtu         = {mtu}
# endpoint is the LOCAL shim, not the relay. The shim owns the TCP connection.
peer = (public-key = {peer_public_key}, allowed-ips = "0.0.0.0/0, ::/0", endpoint = {listen_host}:{listen_port}, keepalive = 25)

[Rule]
# The obfuscator's TCP connection must go out directly, never into Mullvad.
IP-CIDR,{relay_ip}/32,DIRECT,no-resolve
{process_rule}
FINAL,Mullvad
"""


def render_conf(state: dict) -> str:
    relay = state["relay"]
    nm = state["nodemaven"]
    wg = state["wireguard"]
    proc = state.get("process_rule") or \
        f"PROCESS-NAME,/Applications/Google Chrome.app/,{nm['proxy_name']},include-children"
    dry = wg.get("device_id") == "dry-run"
    note = ("# !! DRY-RUN SAMPLE — the private key and tunnel IPs below are placeholders.\n"
            "#    Run `setup` without --dry-run to register a real device and get real ones.\n"
            if dry else "")
    return CONF_TEMPLATE.format(
        version=VERSION,
        stamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        dryrun_note=note,
        country_label=nm.get("location_label", nm["location"]["country"].upper()),
        tcp_port=relay["tcp_port"],
        relay_host=relay["hostname"],
        relay_ip=relay["ipv4"],
        listen_host=state["bridge"]["listen_host"],
        listen_port=state["bridge"]["listen_port"],
        dns=wg.get("dns", WG_DNS),
        nodemaven_host=nm.get("host", NODEMAVEN_HOST),
        nodemaven_port=nm.get("port", NODEMAVEN_SOCKS_PORT),
        proxy_name=nm["proxy_name"],
        nm_username=nm["username"],
        nm_password=nm["password"],
        private_key=wg["private_key"],
        self_ip=wg["self_ip"],
        self_ip_v6=wg["self_ip_v6"],
        mtu=wg.get("mtu", 1280),
        peer_public_key=relay["public_key"],
        process_rule=proc,
    )


def write_conf(path: Path, content: str, backup: bool = True) -> Path | None:
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    bak = None
    if path.exists() and backup:
        stamp = now_stamp()
        bak = path.with_name(path.name + f".bak-{stamp}")
        n = 1
        while bak.exists():          # two writes in the same second must not clobber
            n += 1
            bak = path.with_name(path.name + f".bak-{stamp}-{n}")
        shutil.copy2(path, bak)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(content)
    os.replace(tmp, path)
    return bak


# ═══════════════════════════════════════════════════════════════════════════
# 7. The UDP-over-TCP shim  (this is the "obfuscation layer")
# ═══════════════════════════════════════════════════════════════════════════

class Udp2Tcp:
    """Loopback UDP socket ⇄ length-prefixed TCP stream to a Mullvad relay.

    Surge's WireGuard peer points here. One TCP connection at a time; if it
    drops we transparently dial again (trying the fallback ports) while keeping
    the same UDP port, so Surge never has to be reconfigured.
    """

    def __init__(self, listen_host: str, listen_port: int, relay_ip: str,
                 tcp_ports: list[int], *, verbose: bool = True,
                 connect_timeout: float = 8.0, idle_reconnect: float = 0.0):
        self.listen = (listen_host, listen_port)
        self.relay_ip = relay_ip
        self.tcp_ports = list(tcp_ports)
        self.verbose = verbose
        self.connect_timeout = connect_timeout
        self.idle_reconnect = idle_reconnect
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind(self.listen)
        self.tcp: socket.socket | None = None
        self.lock = threading.Lock()
        self.gen = 0
        self.peer_addr = None          # last UDP sender (fallback route)
        self.peers = {}                # WireGuard sender index -> UDP peer
        self.port_idx = 0
        self.stats = {"up": 0, "down": 0, "reconnects": 0, "failures": 0}
        self.last_rx = time.time()
        self.stop = threading.Event()

    def _learn(self, data: bytes, addr):
        """Remember which local UDP peer owns which WireGuard session index.

        Surge and a `verify` probe can share this shim; replies must go back to
        whoever owns the session, not merely to the last packet's sender.
        """
        self.peer_addr = addr
        if len(data) >= 12 and data[0] in (1, 2, 3):
            idx = int.from_bytes(data[4:8], "little")
            self.peers[idx] = addr
            if len(self.peers) > 64:
                for old in list(self.peers)[:32]:
                    self.peers.pop(old, None)

    def _route(self, payload: bytes):
        """Pick the UDP peer a downlink packet belongs to."""
        if len(payload) >= 12:
            kind = payload[0]
            if kind in (2, 3):
                idx = int.from_bytes(payload[8:12], "little")   # receiver = our index
            elif kind == 4:
                idx = int.from_bytes(payload[4:8], "little")    # receiver = our index
            else:
                idx = None
            if idx is not None and idx in self.peers:
                return self.peers[idx]
        return self.peer_addr

    def _say(self, msg):
        if self.verbose:
            log(f"[udp2tcp {datetime.now().strftime('%H:%M:%S')}] {msg}")

    def _dial(self) -> socket.socket:
        last = None
        for attempt in range(len(self.tcp_ports)):
            port = self.tcp_ports[(self.port_idx + attempt) % len(self.tcp_ports)]
            try:
                s = socket.create_connection((self.relay_ip, port), self.connect_timeout)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                s.settimeout(None)
                self.port_idx = (self.port_idx + attempt) % len(self.tcp_ports)
                self._say(f"TCP up → {self.relay_ip}:{port}")
                return s
            except OSError as exc:
                last = exc
                self._say(f"TCP {self.relay_ip}:{port} failed: {exc}")
        self.stats["failures"] += 1
        raise ConnectionError(f"all TCP ports failed ({last})")

    def _reader(self, sock: socket.socket, gen: int):
        buf = b""
        try:
            while not self.stop.is_set():
                data = sock.recv(65536)
                if not data:
                    break
                buf += data
                while len(buf) >= 2:
                    n = int.from_bytes(buf[:2], "big")
                    if len(buf) < 2 + n:
                        break
                    payload, buf = buf[2:2 + n], buf[2 + n:]
                    self.last_rx = time.time()
                    addr = self._route(payload)
                    if addr and gen == self.gen:
                        try:
                            self.udp.sendto(payload, addr)
                            self.stats["down"] += 1
                        except OSError:
                            pass
        except OSError:
            pass
        finally:
            with self.lock:
                if gen == self.gen:
                    self._say("TCP closed; will redial on next packet")
                    self.tcp = None
                    self.gen += 1
                    self.stats["reconnects"] += 1
            try:
                sock.close()
            except OSError:
                pass

    def _ensure(self) -> socket.socket:
        with self.lock:
            if self.tcp is not None:
                return self.tcp
            sock = self._dial()
            self.tcp = sock
            self.gen += 1
            threading.Thread(target=self._reader, args=(sock, self.gen),
                             daemon=True).start()
            return sock

    def run(self):
        self._say(f"listening on udp://{self.listen[0]}:{self.listen[1]} "
                  f"→ tcp://{self.relay_ip}:{'/'.join(map(str, self.tcp_ports))}")
        backoff = 0.2
        while not self.stop.is_set():
            try:
                data, addr = self.udp.recvfrom(65535)
            except OSError:
                break
            self._learn(data, addr)
            if self.idle_reconnect and time.time() - self.last_rx > self.idle_reconnect:
                with self.lock:
                    if self.tcp is not None:
                        try:
                            self.tcp.close()
                        except OSError:
                            pass
                        self.tcp = None
                        self.gen += 1
            try:
                sock = self._ensure()
                sock.sendall(struct.pack("!H", len(data)) + data)
                self.stats["up"] += 1
                backoff = 0.2
            except (OSError, ConnectionError) as exc:
                with self.lock:
                    dead, self.tcp = self.tcp, None
                    self.gen += 1
                if dead is not None:
                    try:
                        dead.close()
                    except OSError:
                        pass
                self._say(f"send failed: {exc}")
                time.sleep(backoff)
                backoff = min(backoff * 2, 5.0)
        self._say("stopped")

    def close(self):
        self.stop.set()
        for s in (self.udp, self.tcp):
            try:
                if s:
                    s.close()
            except OSError:
                pass


def cmd_bridge(args):
    state = load_state(Path(args.state_dir).expanduser())
    br = state["bridge"]
    relay = state["relay"]
    ports = br.get("tcp_ports") or [relay["tcp_port"]]
    shim = Udp2Tcp(br["listen_host"], br["listen_port"], relay["ipv4"], ports,
                   verbose=not args.quiet,
                   idle_reconnect=float(br.get("idle_reconnect", 0)))
    try:
        shim.run()
    except KeyboardInterrupt:
        pass
    finally:
        shim.close()


# ═══════════════════════════════════════════════════════════════════════════
# 8. LaunchAgent
# ═══════════════════════════════════════════════════════════════════════════

PLIST_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{python}</string>
    <string>{script}</string>
    <string>bridge</string>
    <string>--state-dir</string>
    <string>{state_dir}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"""


def plist_path() -> Path:
    return Path.home() / "Library/LaunchAgents" / f"{PLIST_LABEL}.plist"


def install_service(state_dir: Path) -> None:
    if sys.platform != "darwin":
        log("  (not macOS — skipping LaunchAgent; run `surgechain.py bridge` yourself)")
        return
    p = plist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(PLIST_TEMPLATE.format(
        label=PLIST_LABEL,
        python=sys.executable or "/usr/bin/python3",
        script=str(Path(__file__).resolve()),
        state_dir=str(state_dir),
        log=str(state_dir / "bridge.log"),
    ))
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{PLIST_LABEL}"],
                   capture_output=True)
    r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(p)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        log(f"  ! launchctl bootstrap: {r.stderr.strip()}")
    else:
        log(f"  LaunchAgent installed and started: {p}")


def service_ctl(action: str, state_dir: Path) -> None:
    if sys.platform != "darwin":
        die("service control is macOS-only; use `surgechain.py bridge`")
    uid = os.getuid()
    target = f"gui/{uid}/{PLIST_LABEL}"
    if action == "install":
        install_service(state_dir)
    elif action == "uninstall":
        subprocess.run(["launchctl", "bootout", target], capture_output=True)
        try:
            plist_path().unlink()
        except FileNotFoundError:
            pass
        log("service removed")
    elif action == "start":
        if not plist_path().exists():
            install_service(state_dir)
        else:
            r = subprocess.run(["launchctl", "kickstart", target], capture_output=True, text=True)
            log(r.stderr.strip() or "started")
    elif action == "stop":
        subprocess.run(["launchctl", "kill", "TERM", target], capture_output=True)
        log("stopped")
    elif action == "restart":
        if not plist_path().exists():
            install_service(state_dir)
        else:
            r = subprocess.run(["launchctl", "kickstart", "-k", target],
                               capture_output=True, text=True)
            log(r.stderr.strip() or "restarted")
    elif action == "status":
        r = subprocess.run(["launchctl", "print", target], capture_output=True, text=True)
        if r.returncode != 0:
            log("not loaded")
        else:
            for line in r.stdout.splitlines():
                if re.search(r"state|pid|last exit|program =", line):
                    log(line.strip())
    else:
        die(f"unknown service action: {action}")


# ═══════════════════════════════════════════════════════════════════════════
# 9. NodeMaven reachability check (SOCKS5, stdlib)
# ═══════════════════════════════════════════════════════════════════════════

def check_nodemaven(username: str, password: str, host: str, port: int,
                    timeout: float = 25.0) -> dict:
    """SOCKS5 to ipinfo.io through NodeMaven, directly (not via Mullvad)."""
    out = {"ok": False, "ip": None, "detail": None}
    try:
        s = socket.create_connection((host, port), timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x02\x00\x02")
        rd = _Reader(s)
        if rd.exact(2) != b"\x05\x02":
            out["detail"] = "proxy did not accept username/password auth"
            s.close()
            return out
        u, p = username.encode(), password.encode()
        s.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        auth = rd.exact(2)
        if auth[1] != 0x00:
            out["detail"] = "authentication rejected — check username/password"
            s.close()
            return out
        target = b"ipinfo.io"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + struct.pack(">H", 443))
        head = rd.exact(4)
        if head[1] != 0x00:
            out["detail"] = f"SOCKS5 CONNECT refused (code {head[1]}) — location may have no inventory"
            s.close()
            return out
        if head[3] == 1:
            rd.exact(4)
        elif head[3] == 3:
            rd.exact(rd.exact(1)[0])
        elif head[3] == 4:
            rd.exact(16)
        rd.exact(2)
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(s, server_hostname="ipinfo.io")
        tls.sendall(b"GET /json HTTP/1.1\r\nHost: ipinfo.io\r\n"
                    b"User-Agent: curl/8\r\nAccept: application/json\r\n"
                    b"Connection: close\r\n\r\n")
        rd2 = _Reader(tls)
        status = rd2.line()
        hdrs = {}
        while True:
            line = rd2.line()
            if not line:
                break
            k, _, v = line.decode(errors="replace").partition(":")
            hdrs[k.strip().lower()] = v.strip()
        if "content-length" in hdrs:
            body = rd2.exact(int(hdrs["content-length"]))
        else:
            body = rd2.buf
            while True:
                try:
                    chunk = tls.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                body += chunk
        tls.close()
        info = json.loads(body.decode(errors="replace"))
        out.update(ok=True, ip=info.get("ip"),
                   detail=f"{info.get('country')} {info.get('region')} {info.get('city')} "
                          f"· {info.get('org')}")
    except Exception as exc:                                  # noqa: BLE001
        out["detail"] = f"{type(exc).__name__}: {exc}"
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 10. Commands
# ═══════════════════════════════════════════════════════════════════════════

def _api_proxy(args) -> str | None:
    return getattr(args, "api_proxy", None) or os.environ.get("SURGECHAIN_API_PROXY")


def ask(label: str, default: str | None = None, secret: bool = False) -> str | None:
    """Interactive fallback for anything not given on the command line.

    Only prompts on a real terminal, so pipes/cron/LaunchAgents never hang.
    """
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return None
    except (ValueError, OSError, AttributeError):
        return None
    suffix = f" [{default}]" if default and not secret else ""
    try:
        if secret:
            import getpass
            val = getpass.getpass(f"{label}: ").strip()
        else:
            val = input(f"{label}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return val or default


def _creds(args) -> tuple[str | None, str | None, str | None]:
    account = getattr(args, "mullvad_account", None) or os.environ.get("MULLVAD_ACCOUNT")
    nm_user = getattr(args, "nm_user", None) or os.environ.get("NODEMAVEN_USER")
    nm_pass = getattr(args, "nm_pass", None) or os.environ.get("NODEMAVEN_PASS")
    return account, nm_user, nm_pass


def build_state(args, mv: Mullvad, *, existing: dict | None = None) -> dict:
    account, nm_user, nm_pass = _creds(args)
    if not getattr(args, "location", None):
        args.location = ask("Residential location (e.g. Norway or Norway/Oslo)")
        if not args.location:
            die("--location is required, e.g. --location 'Norway/Oslo'")
    if existing:
        nm_user = nm_user or existing["nodemaven"]["base_user"]
        nm_pass = nm_pass or existing["nodemaven"]["password"]
    nm_user = nm_user or ask("NodeMaven username")
    nm_pass = nm_pass or ask("NodeMaven password", secret=True)
    if not nm_user or not nm_pass:
        die("NodeMaven credentials required: --nm-user and --nm-pass "
            "(or NODEMAVEN_USER / NODEMAVEN_PASS)")

    loc = parse_location(args.location)
    label = args.location

    log("▸ Mullvad: registering a dedicated WireGuard device")
    if args.dry_run:
        priv, pub = wg_keypair()
        dev = {"id": "dry-run", "name": "dry-run", "ipv4_address": "10.69.122.190/32",
               "ipv6_address": "fc00:bbbb:bbbb:bb01::6:7abd/128", "created": "now"}
        reg = {"private_key": b64(priv), "public_key": b64(pub), "device": dev}
        relay_data = json.loads(Path(args.relay_cache).read_text()) if args.relay_cache \
            else mv.relays()
    else:
        reg = register_device(mv, assume_yes=args.yes,
                              reuse_name=args.reuse_device)
        relay_data = mv.relays()

    want_relay = args.mullvad_location
    if want_relay is None:
        want_relay = args.location.split("/")[0]      # default: same country as the exit IP
    relay = pick_relay(relay_data, want_relay, random.Random())
    log(f"  relay: {relay['hostname']} ({relay['ipv4_addr_in']}) "
        f"· {relay_data['locations'][relay['location']]['country']}/"
        f"{relay_data['locations'][relay['location']]['city']}")

    sid = args.sid or new_sid()
    username = build_nodemaven_username(
        nm_user, loc, sid=sid, isp=args.isp, zip_code=args.zip,
        filter_mode=args.filter, speed_fast=args.speed_fast, mobile=args.mobile,
        ipv4_only=args.ipv4_only, ttl=args.ttl, norotate=args.norotate,
        rotating=args.rotating)
    log(f"  NodeMaven username: {username}")

    tcp_ports = [int(p) for p in str(args.tcp_ports).split(",") if p.strip()]
    for p in tcp_ports:
        if p not in UDP2TCP_PORTS:
            log(f"  ! TCP {p} is not one of Mullvad's udp2tcp ports {UDP2TCP_PORTS}")

    proxy_name = args.proxy_name or f"NodeMaven-{loc['country'].upper()}"
    self_ip = reg["device"]["ipv4_address"].split("/")[0]
    self_ip_v6 = (reg["device"].get("ipv6_address") or "").split("/")[0]

    return {
        "version": VERSION,
        "created": datetime.now(timezone.utc).isoformat(),
        "mullvad_account": account,
        "wireguard": {
            "private_key": reg["private_key"],
            "public_key": reg["public_key"],
            "self_ip": self_ip,
            "self_ip_v6": self_ip_v6,
            "dns": args.dns,
            "mtu": args.mtu,
            "device_id": reg["device"].get("id"),
            "device_name": reg["device"].get("name"),
        },
        "relay": {
            "hostname": relay["hostname"],
            "location": relay["location"],
            "ipv4": relay["ipv4_addr_in"],
            "ipv6": relay.get("ipv6_addr_in"),
            "public_key": relay["public_key"],
            "tcp_port": tcp_ports[0],
        },
        "bridge": {
            "listen_host": args.listen_host,
            "listen_port": args.listen_port,
            "tcp_ports": tcp_ports,
            "idle_reconnect": args.idle_reconnect,
        },
        "nodemaven": {
            "base_user": nm_user,
            "password": nm_pass,
            "username": username,
            "sid": sid,
            "location": loc,
            "location_label": label,
            "host": args.nm_host,
            "port": args.nm_port,
            "proxy_name": proxy_name,
        },
        "process_rule": args.process_rule,
        "conf_path": str(Path(args.conf).expanduser()) if args.conf else None,
    }


def cmd_setup(args):
    state_dir = Path(args.state_dir).expanduser()
    account, _, _ = _creds(args)
    if not account and not args.dry_run:
        account = ask("Mullvad account number (16 digits)")
        args.mullvad_account = account
    mv = Mullvad(account, proxy=_api_proxy(args))
    state = build_state(args, mv)
    save_state(state_dir, state)

    if args.install_service:
        log("▸ installing the UDP-over-TCP shim")
        install_service(state_dir)
    elif sys.platform == "darwin" and plist_path().exists():
        service_ctl("restart", state_dir)

    # Probe BEFORE the profile is written: Surge auto-reloads a changed profile,
    # and the probe shares the profile's static key, so doing it the other way
    # round would kick a session Surge has just established.
    verified = True
    if not args.no_verify:
        log("▸ verifying (before the profile is written)")
        verified = _verify(state, args, quick=True)

    conf_path = Path(args.conf).expanduser() if args.conf else None
    if conf_path:
        bak = write_conf(conf_path, render_conf(state))
        log(f"▸ wrote {conf_path}" + (f"  (backup: {bak.name})" if bak else ""))
    else:
        log("▸ no --conf given; config not written (state saved)")
    if not verified:
        log("  ! the profile was written anyway, but the tunnel did not verify —")
        log("    fix the shim/port first, then activate it in Surge.")

    _print_next_steps(state, args)


def _print_next_steps(state, args):
    nm = state["nodemaven"]
    log("")
    log("─" * 72)
    log(f"  Mullvad exit : {state['relay']['hostname']} → {state['wireguard']['self_ip']}")
    log(f"  Transport    : UDP-over-TCP, relay TCP {state['relay']['tcp_port']}")
    log(f"  Shim         : udp://{state['bridge']['listen_host']}:{state['bridge']['listen_port']}")
    log(f"  Residential  : {nm['location_label']} → policy {nm['proxy_name']}")
    log("─" * 72)
    log("  1. shim running?   python3 surgechain.py service status")
    log("  2. Surge → Profile → reload the profile, then set it active")
    log("  3. Surge → Dashboard: 'Mullvad' should show a live WireGuard handshake")
    log(f"  4. open Chrome → https://ipinfo.io  (expect {nm['location_label']})")
    log("")
    log("  new residential IP :  python3 surgechain.py rotate")
    log("  new Mullvad relay  :  python3 surgechain.py relay --mullvad-location 'Sweden/Gothenburg'")
    log("  full check         :  python3 surgechain.py verify")


def _verify(state, args, quick=False) -> bool:
    ok = True
    br, relay, wg = state["bridge"], state["relay"], state["wireguard"]
    if not args.no_wg_check:
        log("  · probing with the profile's own key: if Surge is already running")
        log("    this profile, the probe takes over the session for a moment and")
        log("    Surge re-handshakes right after. --no-wg-check skips the probe.")
        res = probe_wireguard(br["listen_host"], br["listen_port"],
                              unb64(wg["private_key"]), unb64(relay["public_key"]),
                              wg["self_ip"], timeout=args.timeout,
                              want_data=not quick)
        if res["handshake"]:
            log(f"  ✓ WireGuard handshake over TCP {relay['tcp_port']} "
                f"({res['rtt_ms']} ms)")
            if res["dns"]:
                log(f"  ✓ data plane: DNS through the tunnel answered {res['dns']}")
            elif res["error"]:
                log(f"  ! {res['error']}")
                ok = False
        else:
            log(f"  ✗ {res['error']}")
            log("    is the shim running?  python3 surgechain.py service start")
            log(f"    try another port:     python3 surgechain.py relay --tcp-ports 80,443,5001")
            ok = False
    if not quick and not args.no_proxy_check:
        nm = state["nodemaven"]
        res = check_nodemaven(nm["username"], nm["password"], nm["host"], nm["port"])
        if res["ok"]:
            log(f"  ✓ NodeMaven reachable, exit IP {res['ip']} — {res['detail']}")
            want = nm["location"]["country"].upper()
            if res["detail"] and not res["detail"].startswith(want):
                log(f"    (asked for {nm['location_label']}; verify the geo above)")
        else:
            log(f"  ✗ NodeMaven: {res['detail']}")
            ok = False
    return ok


def cmd_verify(args):
    state = load_state(Path(args.state_dir).expanduser())
    sys.exit(0 if _verify(state, args) else 2)


def cmd_rotate(args):
    state_dir = Path(args.state_dir).expanduser()
    state = load_state(state_dir)
    nm = state["nodemaven"]
    account, nm_user, nm_pass = _creds(args)
    base = nm_user or nm["base_user"]
    pwd = nm_pass or nm["password"]
    loc = nm["location"]
    sid = args.sid or new_sid()
    nm["username"] = build_nodemaven_username(
        base, loc, sid=sid, isp=args.isp, zip_code=args.zip,
        filter_mode=args.filter, speed_fast=args.speed_fast, mobile=args.mobile,
        ipv4_only=args.ipv4_only, ttl=args.ttl, norotate=args.norotate,
        rotating=args.rotating)
    nm["sid"] = sid
    nm["base_user"], nm["password"] = base, pwd
    save_state(state_dir, state)
    log(f"new session {sid}")
    log(f"username: {nm['username']}")
    if state.get("conf_path"):
        write_conf(Path(state["conf_path"]), render_conf(state))
        log(f"rewrote {state['conf_path']} — reload the profile in Surge")
    if not args.no_proxy_check:
        res = check_nodemaven(nm["username"], nm["password"], nm["host"], nm["port"])
        log(("  ✓ exit IP " + str(res["ip"]) + " — " + str(res["detail"])) if res["ok"]
            else f"  ✗ {res['detail']}")


def cmd_relay(args):
    state_dir = Path(args.state_dir).expanduser()
    state = load_state(state_dir)
    mv = Mullvad(state.get("mullvad_account"), proxy=_api_proxy(args))
    data = mv.relays()
    want = args.mullvad_location or state["relay"]["location"]
    relay = pick_relay(data, want, random.Random())
    state["relay"].update(hostname=relay["hostname"], location=relay["location"],
                          ipv4=relay["ipv4_addr_in"], ipv6=relay.get("ipv6_addr_in"),
                          public_key=relay["public_key"])
    if args.tcp_ports:
        ports = [int(p) for p in str(args.tcp_ports).split(",") if p.strip()]
        state["bridge"]["tcp_ports"] = ports
        state["relay"]["tcp_port"] = ports[0]
    save_state(state_dir, state)
    log(f"relay → {relay['hostname']} ({relay['ipv4_addr_in']}) "
        f"tcp {state['relay']['tcp_port']}")
    if state.get("conf_path"):
        write_conf(Path(state["conf_path"]), render_conf(state))
        log(f"rewrote {state['conf_path']}")
    if sys.platform == "darwin" and plist_path().exists():
        service_ctl("restart", state_dir)
    if not args.no_wg_check:
        time.sleep(1.0)
        _verify(state, args, quick=True)


def cmd_devices(args):
    account, _, _ = _creds(args)
    account = account or ask("Mullvad account number (16 digits)")
    mv = Mullvad(account, proxy=_api_proxy(args))
    devices = mv.devices()
    me = mv.me()
    limit = me.get("max_devices") or MAX_DEVICES_FALLBACK
    log(f"{len(devices)}/{limit} device slots used")
    for d in sorted(devices, key=lambda x: x.get("created") or ""):
        log(f"  {d.get('created','?'):28}  {d.get('name','?'):22} "
            f"{d.get('ipv4_address','?'):20} {d['id']}")
    if devices:
        newest = max(devices, key=lambda x: x.get("created") or "")
        log(f"newest (the one that gets evicted): {newest.get('name')}")


def cmd_evict(args):
    account, _, _ = _creds(args)
    account = account or ask("Mullvad account number (16 digits)")
    mv = Mullvad(account, proxy=_api_proxy(args))
    devices = mv.devices()
    if not devices:
        log("no devices")
        return
    target = None
    if args.device_id:
        target = next((d for d in devices if d["id"] == args.device_id), None)
        if not target:
            die("no device with that id")
    elif args.name:
        target = next((d for d in devices if d.get("name") == args.name), None)
        if not target:
            die("no device with that name")
    else:
        target = max(devices, key=lambda x: x.get("created") or "")
    log(f"deleting {target.get('name')} ({target['id']})")
    mv.delete_device(target["id"])
    log("done")


def cmd_locations(args):
    mv = Mullvad(None, proxy=_api_proxy(args))
    data = mv.relays()
    locs = data["locations"]
    counts = {}
    for r in data["wireguard"]["relays"]:
        if r.get("active"):
            counts[r["location"]] = counts.get(r["location"], 0) + 1
    log("Mullvad WireGuard locations (use with --mullvad-location):")
    for code in sorted(locs):
        if code in counts:
            l = locs[code]
            log(f"  {code:10} {l['country']}/{l['city']:22} {counts[code]} relays")
    log("")
    log("NodeMaven targeting: --location 'Country' or 'Country/City' "
        "(or 'Country/Region/City'); ~190 countries, ISO-2 codes.")


def cmd_show(args):
    state = load_state(Path(args.state_dir).expanduser())
    if args.conf_only:
        print(render_conf(state), end="")
    else:
        red = json.loads(json.dumps(state))
        if not args.secrets:
            red["wireguard"]["private_key"] = "…redacted (use --secrets)"
            red["nodemaven"]["password"] = "…redacted"
            if red.get("mullvad_account"):
                red["mullvad_account"] = "…redacted"
        print(json.dumps(red, indent=2))


def cmd_service(args):
    service_ctl(args.action, Path(args.state_dir).expanduser())


# ═══════════════════════════════════════════════════════════════════════════
# 11. CLI
# ═══════════════════════════════════════════════════════════════════════════

def add_common(p):
    p.add_argument("--state-dir", default=str(STATE_DIR_DEFAULT),
                   help=f"where state/logs live (default {STATE_DIR_DEFAULT})")
    p.add_argument("--api-proxy", help="proxy for api.mullvad.net, e.g. "
                                       "http://127.0.0.1:6152 or socks5://user:pass@host:1080")
    p.add_argument("--mullvad-account", help="16-digit account number (or MULLVAD_ACCOUNT)")


def add_nm(p):
    p.add_argument("--nm-user", help="NodeMaven base username (or NODEMAVEN_USER)")
    p.add_argument("--nm-pass", help="NodeMaven password (or NODEMAVEN_PASS)")
    p.add_argument("--nm-host", default=NODEMAVEN_HOST)
    p.add_argument("--nm-port", type=int, default=NODEMAVEN_SOCKS_PORT,
                   help="SOCKS5 port: 1080-2080 or 42000-43000")
    p.add_argument("--sid", help="session id (13 chars); default: random")
    p.add_argument("--isp", help="carrier filter, e.g. bt, verizon")
    p.add_argument("--zip", help="ZIP targeting (replaces region/city)")
    p.add_argument("--filter", default="medium",
                   choices=["medium", "low", "high", "none"], help="IP quality filter")
    p.add_argument("--speed-fast", action="store_true", help="add -speed-fast")
    p.add_argument("--mobile", action="store_true", help="mobile IPs instead of residential")
    p.add_argument("--ipv4-only", action="store_true")
    p.add_argument("--ttl", type=int, help="sticky session lifetime in seconds (60-86400)")
    p.add_argument("--norotate", action="store_true", help="never substitute a new IP")
    p.add_argument("--rotating", action="store_true", help="new IP every request (no sid)")
    p.add_argument("--proxy-name", help="Surge policy name (default NodeMaven-<CC>)")
    p.add_argument("--no-proxy-check", action="store_true")


def add_wg(p):
    p.add_argument("--mullvad-location",
                   help="relay: 'Norway', 'Norway/Oslo', 'no-osl' or 'no-osl-wg-001'. "
                        "Default: same country as --location")
    p.add_argument("--tcp-ports", default="443,80,5001",
                   help="Mullvad udp2tcp ports, tried in order (default 443,80,5001)")
    p.add_argument("--listen-host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=DEFAULT_LOCAL_UDP,
                   help="loopback UDP port Surge's WireGuard endpoint uses")
    p.add_argument("--idle-reconnect", type=float, default=0.0,
                   help="force a fresh TCP connection after N idle seconds (0=off)")
    p.add_argument("--dns", default=WG_DNS)
    p.add_argument("--mtu", type=int, default=1280)
    p.add_argument("--no-wg-check", action="store_true",
                   help="skip the WireGuard probe. The probe reuses the SAME static "
                        "key as Surge, so it resets a live session — use this flag "
                        "to check only NodeMaven while Surge is running")
    p.add_argument("--timeout", type=float, default=8.0)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="surgechain.py",
        description="Mullvad WireGuard-over-TCP → NodeMaven residential, for Surge on macOS.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("setup", help="provision everything and write the Surge profile")
    add_common(p)
    add_nm(p)
    add_wg(p)
    p.add_argument("--location",
                   help="'Norway' | 'Norway/Oslo' | 'US/California/Los Angeles' | 'no'. "
                        "Asked interactively if omitted")
    p.add_argument("--conf", help="path to the Surge profile to overwrite (e.g. Test.conf)")
    p.add_argument("--process-rule", help="full Surge PROCESS-NAME rule line")
    p.add_argument("--install-service", action="store_true",
                   help="install + start the LaunchAgent for the shim")
    p.add_argument("--reuse-device", metavar="NAME",
                   help="rotate the key on an existing device instead of creating one")
    p.add_argument("--yes", action="store_true", default=True,
                   help="evict the newest device without asking (default)")
    p.add_argument("--ask", dest="yes", action="store_false",
                   help="confirm before evicting a device")
    p.add_argument("--no-verify", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="no API writes; fake tunnel IPs")
    p.add_argument("--relay-cache", help="local relays JSON (for --dry-run/offline)")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("rotate", help="new NodeMaven session → new residential IP")
    add_common(p)
    add_nm(p)
    p.set_defaults(func=cmd_rotate)

    p = sub.add_parser("relay", help="switch Mullvad relay / TCP port")
    add_common(p)
    add_wg(p)
    p.set_defaults(func=cmd_relay)

    p = sub.add_parser("verify", help="handshake + tunnel DNS + NodeMaven checks")
    add_common(p)
    add_wg(p)
    p.add_argument("--no-proxy-check", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("devices", help="list Mullvad device slots")
    add_common(p)
    p.set_defaults(func=cmd_devices)

    p = sub.add_parser("evict", help="delete a device (default: the newest)")
    add_common(p)
    p.add_argument("--device-id")
    p.add_argument("--name")
    p.set_defaults(func=cmd_evict)

    p = sub.add_parser("locations", help="list Mullvad relay locations")
    add_common(p)
    p.set_defaults(func=cmd_locations)

    p = sub.add_parser("show", help="print state or the rendered profile")
    p.add_argument("--state-dir", default=str(STATE_DIR_DEFAULT))
    p.add_argument("--conf-only", action="store_true")
    p.add_argument("--secrets", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("service", help="control the LaunchAgent")
    p.add_argument("action", choices=["install", "uninstall", "start", "stop",
                                      "restart", "status"])
    p.add_argument("--state-dir", default=str(STATE_DIR_DEFAULT))
    p.set_defaults(func=cmd_service)

    p = sub.add_parser("bridge", help="run the UDP-over-TCP shim in the foreground")
    p.add_argument("--state-dir", default=str(STATE_DIR_DEFAULT))
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_bridge)

    args = ap.parse_args(argv)
    try:
        args.func(args)
    except HTTPError as exc:
        die(str(exc))
    except (ConnectionError, socket.timeout, OSError) as exc:
        die(f"network: {exc}\n"
            f"  if api.mullvad.net is blocked, try --api-proxy http://127.0.0.1:6152 "
            f"(Surge) or --api-proxy socks5://<nm-user>:<nm-pass>@{NODEMAVEN_HOST}:1080")
    except KeyboardInterrupt:
        die("interrupted", 130)


if __name__ == "__main__":
    main()
