//! WireGuard's `KDF_n` — HMAC-BLAKE2s based HKDF.
//!
//! ```text
//! T0 = HMAC(key, input)
//! T1 = HMAC(T0, 0x01)
//! Ti = HMAC(T0, T(i-1) || i)
//! ```

use super::hash::hmac_blake2s;

/// Derive `n` 32-byte keys. `n` is 1, 2 or 3 everywhere WireGuard uses it.
pub fn kdf(key: &[u8], input: &[u8], n: usize) -> Vec<[u8; 32]> {
    debug_assert!((1..=3).contains(&n));
    let mut out = Vec::with_capacity(n);
    let t0 = hmac_blake2s(key, input);
    let mut prev: Vec<u8> = Vec::with_capacity(33);
    for i in 1..=n as u8 {
        let mut data = Vec::with_capacity(prev.len() + 1);
        data.extend_from_slice(&prev);
        data.push(i);
        let next = hmac_blake2s(&t0, &data);
        prev = next.to_vec();
        out.push(next);
    }
    out
}

/// `KDF1` returning just the chain key.
pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    kdf(key, input, 1)[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Computed with Python's hmac.new(key, data, hashlib.blake2s), i.e. an
    // independent implementation of the same construction.
    #[test]
    fn kdf3_matches_python_reference() {
        // Exactly bytes.fromhex("2211" * 16): 0x22, 0x11 repeated.
        let ck: Vec<u8> = [0x22u8, 0x11].iter().copied().cycle().take(32).collect();
        let out = kdf(&ck, b"input-material", 3);
        assert_eq!(out.len(), 3);
        assert_eq!(
            hex(&out[0]),
            "5bc1dfdf0e501194156e9763411bd4685c0203d19c7727c7fbe03dd56a1d9bc2"
        );
        assert_eq!(
            hex(&out[1]),
            "986ef051655dd55a379e4b95d64a3b3480112120c78a13f7088211fccff7da68"
        );
        assert_eq!(
            hex(&out[2]),
            "621b660e9880313e9a911a29a3bd99806f6deeb5a3a828808b198f4bc0b9031b"
        );
    }

    #[test]
    fn kdf1_is_the_first_of_kdf2() {
        let a = kdf1(b"k", b"i");
        let b = kdf(b"k", b"i", 2);
        assert_eq!(a, b[0]);
        assert_ne!(b[0], b[1]);
    }
}
