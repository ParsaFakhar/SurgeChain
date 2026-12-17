//! ChaCha20-Poly1305 with WireGuard's nonce layout.
//!
//! WireGuard uses a 96-bit nonce of `4 zero bytes || u64 little-endian counter`.
//! Handshake messages always use counter 0; transport messages use the packet
//! counter. Getting that byte order wrong is invisible until traffic flows, so
//! it is centralised here and tested.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};

use crate::{Error, Result};

/// WireGuard's nonce: 4 zero bytes followed by the counter in little-endian.
pub fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Encrypt with an explicit 12-byte nonce (RFC 8439 form). Exposed for tests
/// that must reproduce the RFC vectors; production code uses [`seal`].
pub fn seal_raw(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("ChaCha20-Poly1305 encryption cannot fail for a valid key/nonce")
}

/// Decrypt with an explicit 12-byte nonce.
pub fn open_raw(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(Error::user("ciphertext shorter than the Poly1305 tag"));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::user("AEAD authentication failed"))
}

/// WireGuard encryption: appends the 16-byte tag.
pub fn seal(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    seal_raw(key, &wg_nonce(counter), plaintext, aad)
}

/// WireGuard decryption. Authentication failure is an error, never a panic.
pub fn open(key: &[u8; 32], counter: u64, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    open_raw(key, &wg_nonce(counter), ciphertext, aad)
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

    /// RFC 8439 section 2.8.2, the full AEAD example.
    #[test]
    fn rfc8439_aead_vector() {
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let sealed = seal_raw(&key, &nonce, plaintext, &aad);
        assert_eq!(
            hex(&sealed[..32]),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        );
        assert_eq!(
            hex(&sealed[sealed.len() - 16..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(open_raw(&key, &nonce, &sealed, &aad).unwrap(), plaintext);
    }

    #[test]
    fn wireguard_nonce_is_four_zeros_then_le_counter() {
        assert_eq!(wg_nonce(0), [0u8; 12]);
        let n = wg_nonce(0x0102_0304_0506_0708);
        assert_eq!(&n[..4], &[0, 0, 0, 0]);
        assert_eq!(&n[4..], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn counter_changes_the_ciphertext() {
        let key = [7u8; 32];
        let a = seal(&key, 0, b"payload", b"");
        let b = seal(&key, 1, b"payload", b"");
        assert_ne!(a, b);
        assert_eq!(open(&key, 0, &a, b"").unwrap(), b"payload");
        assert_eq!(open(&key, 1, &b, b"").unwrap(), b"payload");
    }

    #[test]
    fn tampering_and_wrong_aad_are_rejected() {
        let key = [9u8; 32];
        let mut ct = seal(&key, 5, b"hello", b"aad");
        ct[0] ^= 1;
        assert!(open(&key, 5, &ct, b"aad").is_err());
        let good = seal(&key, 5, b"hello", b"aad");
        assert!(open(&key, 5, &good, b"other").is_err());
        assert!(open(&key, 5, &[0u8; 4], b"").is_err());
    }

    #[test]
    fn empty_plaintext_still_produces_a_tag() {
        // This is exactly the handshake response's `empty` field.
        let ct = seal(&[1u8; 32], 0, b"", b"hash");
        assert_eq!(ct.len(), 16);
        assert_eq!(open(&[1u8; 32], 0, &ct, b"hash").unwrap(), Vec::<u8>::new());
    }
}
