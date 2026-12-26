//! X25519 key agreement.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// Returned when Diffie-Hellman yields the all-zero point (a low-order peer key).
#[derive(Debug, thiserror::Error)]
#[error("peer public key is a low-order point; refusing to use the shared secret")]
pub struct UnexpectedIdentity;

/// An X25519 keypair whose secret is zeroed on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Keypair {
    #[zeroize(skip)]
    secret: StaticSecret,
    public: [u8; 32],
}

impl Keypair {
    /// Generate from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self::from_secret(bytes)
    }

    pub fn from_secret(mut secret: [u8; 32]) -> Self {
        let sk = StaticSecret::from(secret);
        let public = PublicKey::from(&sk).to_bytes();
        secret.zeroize();
        Self { secret: sk, public }
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = B64
            .decode(encoded.trim())
            .map_err(|e| Error::user(format!("private key is not valid base64: {e}")))?;
        let len = raw.len();
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| Error::user(format!("private key must be 32 bytes, got {len}")))?;
        Ok(Self::from_secret(bytes))
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.public)
    }

    pub fn secret_base64(&self) -> String {
        B64.encode(self.secret.to_bytes())
    }

    /// Raw Diffie-Hellman. Rejects the all-zero output explicitly (RFC 7748 §6.1),
    /// which the Python implementation did not do.
    pub fn dh(&self, peer: &[u8; 32]) -> std::result::Result<[u8; 32], UnexpectedIdentity> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(UnexpectedIdentity);
        }
        Ok(shared.to_bytes())
    }
}

/// Derive a public key from a base64 private key without keeping the keypair.
pub fn public_from_secret_base64(encoded: &str) -> Result<[u8; 32]> {
    Ok(Keypair::from_base64(encoded)?.public())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// RFC 7748 section 6.1.
    #[test]
    fn rfc7748_key_agreement() {
        let a = Keypair::from_secret(unhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let b = Keypair::from_secret(unhex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            a.public(),
            unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b.public(),
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let want = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(a.dh(&b.public()).unwrap(), want);
        assert_eq!(b.dh(&a.public()).unwrap(), want);
    }

    #[test]
    fn all_zero_peer_key_is_rejected() {
        let a = Keypair::generate();
        assert!(a.dh(&[0u8; 32]).is_err());
    }

    #[test]
    fn base64_round_trip() {
        let a = Keypair::generate();
        let b = Keypair::from_base64(&a.secret_base64()).unwrap();
        assert_eq!(a.public(), b.public());
        assert!(Keypair::from_base64("not base64!").is_err());
        assert!(Keypair::from_base64(&B64.encode([0u8; 31])).is_err());
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(Keypair::generate().public(), Keypair::generate().public());
    }
}
