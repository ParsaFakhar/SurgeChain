//! BLAKE2s and HMAC-BLAKE2s as used by WireGuard.

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac, Blake2sMac256, Digest};

/// BLAKE2s block size, which HMAC needs.
const BLOCK: usize = 64;

/// BLAKE2s-256, unkeyed.
pub fn blake2s(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

/// Keyed BLAKE2s-256.
pub fn blake2s_keyed(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Blake2sMac256 as KeyInit>::new_from_slice(key)
        .expect("BLAKE2s accepts keys of 1..=32 bytes");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

/// Keyed BLAKE2s truncated to 16 bytes — exactly what WireGuard's `mac1` is.
///
/// A 16-byte BLAKE2s digest is a *different instance* from a truncated 32-byte
/// one: the digest length is part of the parameter block. This is the keyed
/// variant with an explicit output size, i.e. exactly
/// `hashlib.blake2s(data, key=key, digest_size=16)`.
pub fn blake2s16_keyed(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key)
        .expect("BLAKE2s accepts keys of 1..=32 bytes");
    Mac::update(&mut mac, data);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&mac.finalize_fixed());
    tag
}

/// HMAC-BLAKE2s, the PRF behind WireGuard's KDF.
///
/// Implemented here rather than via the `hmac` crate because `Blake2s256` uses a
/// lazy buffer kind that `hmac::Hmac` refuses. The construction is plain
/// FIPS-198 HMAC over a 64-byte block and carries no secret-dependent branches;
/// it is pinned by four known-answer vectors computed with CPython's `hmac`
/// module.
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&blake2s(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = blake2s(&inner);

    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    blake2s(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 7693 appendix B.
    #[test]
    fn blake2s_rfc7693_vectors() {
        assert_eq!(
            hex(&blake2s(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex(&blake2s(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    // Computed with Python's hashlib.blake2s(key=..., digest_size=16).
    #[test]
    fn keyed_16_byte_digest_matches_python() {
        let key = unhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        let data = vec![0u8; 148];
        assert_eq!(
            hex(&blake2s16_keyed(&key, &data)),
            "4001a6b65d6d0a7f9455fa6907622e94"
        );
    }

    // Four vectors from CPython's hmac module: short key, empty key/data,
    // over-long key (exercises the pre-hash branch) and an exactly-64-byte key.
    #[test]
    fn hmac_matches_python() {
        let key = unhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        assert_eq!(
            hex(&hmac_blake2s(&key, b"x")),
            "c4b9b903889f56caf115972f188003dd8bb8d39e400bf6e7cf3598b37a03f48c"
        );
        assert_eq!(
            hex(&hmac_blake2s(b"", b"")),
            "eaf4bb25938f4d20e72656bbbc7a9bf63c0c18537333c35bdb67db1402661acd"
        );
        let long: Vec<u8> = (0u8..100).collect();
        assert_eq!(
            hex(&hmac_blake2s(&long, b"message")),
            "0d91cbef198cf7e3847de5efd2c35fa5e8b8f90b5d751a12f7c76154a6d0b56f"
        );
        assert_eq!(
            hex(&hmac_blake2s(&[0u8; 64], b"abc")),
            "4a79a31b10a8c34b7c89735b8088e6b810b4bad4f36d671b65ca2ea0914952bf"
        );
    }

    #[test]
    fn keyed_and_unkeyed_differ() {
        assert_ne!(blake2s(b"data"), blake2s_keyed(b"key", b"data"));
    }
}
