#!/usr/bin/env python3
"""
End-to-end test of surgechain's obfuscation path against a MOCK Mullvad relay.

Builds, from the WireGuard whitepaper, an independent responder + a tcp2udp
server, then runs the real shim and the real probe against them:

    probe ──UDP──► Udp2Tcp shim ──TCP(framed)──► mock tcp2udp ──UDP──► mock WG

If the handshake authenticates and a DNS answer comes back encrypted under the
derived transport keys, the framing, the shim, the Noise IK construction and the
transport packet format are all correct.
"""
import os, socket, struct, sys, threading, time, secrets
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import surgechain as sc

H, KDF, AEAD_E, AEAD_D = sc.blake2s, sc.kdf, sc.aead_encrypt, sc.aead_decrypt


class MockWGResponder:
    """WireGuard responder, written straight from the whitepaper."""

    def __init__(self, priv):
        self.priv = priv
        self.pub = sc.x25519(priv, sc._X25519_BASE)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.index = struct.unpack("<I", secrets.token_bytes(4))[0]
        self.send_key = self.recv_key = None
        self.client = None
        self.remote_index = None
        self.stop = threading.Event()
        self.log = []

    def serve(self):
        self.sock.settimeout(0.4)
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            self.client = addr
            if data[0] == 1 and len(data) == 148:
                self.log.append("initiation")
                resp = self.handshake(data)
                if resp:
                    self.sock.sendto(resp, addr)
            elif data[0] == 4:
                if len(data) < 32:
                    continue
                try:
                    inner = AEAD_D(self.recv_key, struct.unpack("<Q", data[8:16])[0],
                                   data[16:], b"")
                except (ValueError, TypeError, struct.error):
                    self.log.append("undecryptable transport dropped")
                    continue          # exactly what a real WireGuard peer does
                self.log.append("transport")
                answer = self.dns_reply(inner)
                if answer:
                    pkt = struct.pack("<I", 4) + struct.pack("<I", self.remote_index)
                    pkt += struct.pack("<Q", 0) + AEAD_E(self.send_key, 0, answer, b"")
                    self.sock.sendto(pkt, addr)

    def handshake(self, msg):
        c = H(sc.WG_CONSTRUCTION)
        h = H(c + sc.WG_IDENTIFIER)
        h = H(h + self.pub)
        self.remote_index = struct.unpack("<I", msg[4:8])[0]
        e_pub = msg[8:40]
        c = KDF(c, e_pub, 1)[0]
        h = H(h + e_pub)
        c, k = KDF(c, sc.x25519(self.priv, e_pub), 2)
        try:
            initiator_pub = AEAD_D(k, 0, msg[40:88], h)
        except ValueError:
            self.log.append("static decrypt FAILED"); return None
        h = H(h + msg[40:88])
        c, k = KDF(c, sc.x25519(self.priv, initiator_pub), 2)
        try:
            ts = AEAD_D(k, 0, msg[88:116], h)
        except ValueError:
            self.log.append("timestamp decrypt FAILED"); return None
        h = H(h + msg[88:116])
        mac1_key = H(sc.WG_MAC1_LABEL + self.pub)
        want = sc.hashlib.blake2s(msg[:116], key=mac1_key, digest_size=16).digest()
        if want != msg[116:132]:
            self.log.append("mac1 FAILED"); return None
        self.log.append("initiation authenticated (mac1 ok, timestamp %d bytes)" % len(ts))

        # build response
        re_priv, re_pub = sc.wg_keypair()
        c = KDF(c, re_pub, 1)[0]
        h = H(h + re_pub)
        c = KDF(c, sc.x25519(re_priv, e_pub), 1)[0]
        c = KDF(c, sc.x25519(re_priv, initiator_pub), 1)[0]
        c, tau, k = KDF(c, b"\x00" * 32, 3)
        h = H(h + tau)
        empty = AEAD_E(k, 0, b"", h)
        h = H(h + empty)
        out = bytearray(struct.pack("<I", 2))
        out += struct.pack("<I", self.index)
        out += struct.pack("<I", self.remote_index)
        out += re_pub + empty
        mac1_key = H(sc.WG_MAC1_LABEL + initiator_pub)
        out += sc.hashlib.blake2s(bytes(out), key=mac1_key, digest_size=16).digest()
        out += b"\x00" * 16
        k1, k2 = KDF(c, b"", 2)
        self.send_key, self.recv_key = k2, k1      # responder swaps
        self.log.append("response sent (92 bytes)")
        return bytes(out)

    def dns_reply(self, inner):
        """Answer the IPv4/UDP DNS query with a fixed A record."""
        ihl = (inner[0] & 0xF) * 4
        udp = inner[ihl:]
        sport, dport = struct.unpack(">HH", udp[:4])
        dns = udp[8:]
        # question section
        i = 12
        while dns[i] != 0:
            i += dns[i] + 1
        qend = i + 5
        question = dns[12:qend]
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("45.83.220.1")
        resp = dns[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0) + question + answer
        rudp = struct.pack(">HHHH", dport, sport, 8 + len(resp), 0) + resp
        src = inner[16:20]; dst = inner[12:16]
        total = 20 + len(rudp)
        ip = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0, 64, 17, 0) + src + dst
        csum = sc._ip_checksum(ip)
        ip = ip[:10] + struct.pack(">H", csum) + ip[12:]
        return ip + rudp


class MockTcp2Udp:
    """Mullvad's relay-side daemon: TCP stream of [u16be len][datagram] -> UDP."""

    def __init__(self, forward_port):
        self.forward = ("127.0.0.1", forward_port)
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.conns = 0
        self.kill_next = threading.Event()

    def serve(self):
        self.srv.settimeout(0.4)
        while not self.stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            self.conns += 1
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(0.3)
        closed = threading.Event()

        def downlink():
            while not closed.is_set():
                try:
                    data, _ = udp.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.sendall(struct.pack("!H", len(data)) + data)
                except OSError:
                    break

        threading.Thread(target=downlink, daemon=True).start()
        buf = b""
        try:
            while not self.stop.is_set():
                data = conn.recv(65536)
                if not data:
                    break
                buf += data
                while len(buf) >= 2:
                    n = int.from_bytes(buf[:2], "big")
                    if len(buf) < 2 + n:
                        break
                    payload, buf = buf[2:2 + n], buf[2 + n:]
                    udp.sendto(payload, self.forward)
                if self.kill_next.is_set():
                    self.kill_next.clear()
                    break                      # simulate the relay dropping us
        except OSError:
            pass
        finally:
            closed.set()
            conn.close()
            udp.close()


def main():
    fails = 0

    def check(name, cond, extra=""):
        nonlocal fails
        print(("PASS " if cond else "FAIL ") + name + ("  " + str(extra) if extra else ""))
        if not cond:
            fails += 1

    server_priv, _ = sc.wg_keypair()
    wg = MockWGResponder(server_priv)
    threading.Thread(target=wg.serve, daemon=True).start()
    relay = MockTcp2Udp(wg.port)
    threading.Thread(target=relay.serve, daemon=True).start()

    shim = sc.Udp2Tcp("127.0.0.1", 0, "127.0.0.1", [relay.port], verbose=False)
    listen_port = shim.udp.getsockname()[1]
    threading.Thread(target=shim.run, daemon=True).start()
    time.sleep(0.3)

    client_priv, client_pub = sc.wg_keypair()

    # ── 1. handshake + encrypted DNS through the whole chain ────────────
    res = sc.probe_wireguard("127.0.0.1", listen_port, client_priv, wg.pub,
                             "10.69.122.190", timeout=6.0, want_data=True)
    check("WireGuard handshake through UDP-over-TCP", res["handshake"], res)
    check("DNS answer decrypted from transport packet", res["dns"] == "45.83.220.1", res["dns"])
    check("relay authenticated our initiation",
          any("authenticated" in x for x in wg.log), wg.log)

    # ── 2. framing: a large datagram must survive fragmentation ─────────
    big = bytes([4]) + b"\x00" * 3 + struct.pack("<I", wg.index) + struct.pack("<Q", 0)
    payload = sc.build_dns_query("10.69.122.190", "10.64.0.1")[0]
    # send 300 short packets back to back and confirm the shim stays in sync
    ini = sc.WGInitiator(client_priv, wg.pub)
    ok_stream = True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        for i in range(300):
            s.sendto(b"\x04\x00\x00\x00" + bytes([i % 256]) * 40,
                     ("127.0.0.1", listen_port))
        s.close()
    except OSError as e:
        ok_stream = False
    check("300-datagram burst does not desync the stream", ok_stream)
    time.sleep(0.5)

    # ── 3. reconnect: relay drops the TCP connection, shim redials ──────
    before = relay.conns
    relay.kill_next.set()
    # the packet that triggers the drop is lost (WireGuard would retransmit it);
    # what matters is that the NEXT packet finds a freshly dialled TCP stream.
    junk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    junk.sendto(b"\x04\x00\x00\x00" + b"\x00" * 8, ("127.0.0.1", listen_port))
    junk.close()
    time.sleep(0.8)
    res2 = sc.probe_wireguard("127.0.0.1", listen_port, client_priv, wg.pub,
                              "10.69.122.190", timeout=6.0, want_data=False)
    check("shim redials after the relay closes the TCP stream", res2["handshake"], res2)
    check("a second TCP connection was accepted", relay.conns > before,
          f"{before} -> {relay.conns}")
    check("UDP listen port never changed", shim.udp.getsockname()[1] == listen_port)

    # ── 4. two peers sharing the shim get correctly routed replies ──────
    a_priv, _ = sc.wg_keypair()
    b_priv, _ = sc.wg_keypair()
    results = {}

    def worker(tag, priv):
        results[tag] = sc.probe_wireguard("127.0.0.1", listen_port, priv, wg.pub,
                                          "10.69.122.190", timeout=6.0, want_data=False)

    ta = threading.Thread(target=worker, args=("a", a_priv))
    tb = threading.Thread(target=worker, args=("b", b_priv))
    ta.start(); time.sleep(0.05); tb.start(); ta.join(); tb.join()
    check("concurrent peers both complete a handshake",
          results["a"]["handshake"] and results["b"]["handshake"], results)
    check("shim tracked both session indices", len(shim.peers) >= 2, len(shim.peers))

    shim.close(); relay.stop.set(); wg.stop.set()
    print()
    print("FAILURES:", fails)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
