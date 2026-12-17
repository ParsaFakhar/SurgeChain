#!/usr/bin/env python3
"""Known-answer tests for the crypto used by surgechain's WireGuard probe."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import surgechain as sc

fails = 0
def check(name, got, want):
    global fails
    ok = got == want
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails += 1
        print("   got ", got if isinstance(got, str) else got.hex())
        print("   want", want if isinstance(want, str) else want.hex())

# ── RFC 7748 §5.2 X25519 ────────────────────────────────────────────────
k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
check("x25519 vector 1", sc.x25519(k, u),
      bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
k = bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
u = bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
check("x25519 vector 2", sc.x25519(k, u),
      bytes.fromhex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"))

# RFC 7748 §6.1 Diffie-Hellman
a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
a_pub  = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
b_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
b_pub  = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
check("x25519 alice pub", sc.x25519(a_priv, sc._X25519_BASE), a_pub)
check("x25519 bob pub",   sc.x25519(b_priv, sc._X25519_BASE), b_pub)
check("x25519 shared a",  sc.x25519(a_priv, b_pub), shared)
check("x25519 shared b",  sc.x25519(b_priv, a_pub), shared)

# ── RFC 8439 §2.3.2 ChaCha20 block ──────────────────────────────────────
key = bytes(range(32))
nonce = bytes.fromhex("000000090000004a00000000")
blk = sc._chacha_block(key, 1, nonce)
check("chacha20 block", blk, bytes.fromhex(
    "10f1e7e4d13b5915500fdd1fa32071c4"
    "c7d1f4c733c068030422aa9ac3d46c4e"
    "d2826446079faa0914c2d705d98b02a2"
    "b5129cd1de164eb9cbd083e8a2503c4e"))

# ── RFC 8439 §2.4.2 ChaCha20 encryption ─────────────────────────────────
plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
         b"only one tip for the future, sunscreen would be it.")
nonce2 = bytes.fromhex("000000000000004a00000000")
ct = sc.chacha20_xor(key, 1, nonce2, plain)
check("chacha20 encrypt", ct, bytes.fromhex(
    "6e2e359a2568f98041ba0728dd0d6981"
    "e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b357"
    "1639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e"
    "52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42"
    "874d"))

# ── RFC 8439 §2.5.2 Poly1305 ────────────────────────────────────────────
pkey = bytes.fromhex("85d6be7857556d337f4452fe42d506a8"
                     "0103808afb0db2fd4abff6af4149f51b")
msg = b"Cryptographic Forum Research Group"
check("poly1305", sc._poly1305(pkey, msg), bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9"))

# ── RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 ──────────────────────────────
aead_key = bytes.fromhex("808182838485868788898a8b8c8d8e8f"
                         "909192939495969798999a9b9c9d9e9f")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
nonce3 = bytes.fromhex("070000004041424344454647")
# our API takes a u64 counter with 4 zero prefix; emulate the RFC nonce directly
import struct
def rfc_aead(key, nonce, plain, aad):
    otk = sc._chacha_block(key, 0, nonce)[:32]
    c = sc.chacha20_xor(key, 1, nonce, plain)
    md = aad + sc._pad16(len(aad)) + c + sc._pad16(len(c))
    md += struct.pack("<Q", len(aad)) + struct.pack("<Q", len(c))
    return c + sc._poly1305(otk, md)
want = bytes.fromhex(
    "d31a8d34648e60db7b86afbc53ef7ec2"
    "a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b"
    "1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58"
    "fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b"
    "6116") + bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
check("rfc8439 aead", rfc_aead(aead_key, nonce3, plain, aad), want)

# our counter-based wrapper: nonce = 00000000 || u64LE(counter)
ctr = 0x4746454443424140
check("aead wrapper matches rfc nonce layout",
      sc.aead_encrypt(aead_key, ctr, plain, aad),
      rfc_aead(aead_key, b"\x00\x00\x00\x00" + struct.pack("<Q", ctr), plain, aad))
check("aead roundtrip", sc.aead_decrypt(aead_key, 7, sc.aead_encrypt(aead_key, 7, b"hello", b"aad"), b"aad"), b"hello")
try:
    sc.aead_decrypt(aead_key, 7, sc.aead_encrypt(aead_key, 7, b"hello", b"aad"), b"bad")
    check("aead rejects wrong aad", "no error", "ValueError")
except ValueError:
    check("aead rejects wrong aad", "ValueError", "ValueError")

# ── WireGuard KDF sanity (self-consistency + length) ────────────────────
outs = sc.kdf(b"\x01" * 32, b"input", 3)
check("kdf output count/size", (len(outs), {len(o) for o in outs}), (3, {32}))

print()
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
