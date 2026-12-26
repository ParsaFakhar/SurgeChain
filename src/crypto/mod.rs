//! Cryptographic primitives, all from audited crates.
//!
//! The Python original hand-wrote X25519, ChaCha20, Poly1305 and the WireGuard
//! KDF. They were correct (they pass the RFC vectors) but hand-written field
//! arithmetic and a hand-written Poly1305 are a liability: constant-time
//! behaviour is hard to prove and a single typo in a refactor is silent. This
//! module keeps the *transcript logic* (which is WireGuard-specific and not
//! available as a crate) but delegates every primitive to RustCrypto /
//! dalek, which are constant-time and widely reviewed.

pub mod aead;
pub mod hash;
pub mod kdf;
pub mod x25519;

pub use aead::{open, seal, seal_raw};
pub use hash::{blake2s, blake2s16_keyed, blake2s_keyed, hmac_blake2s};
pub use kdf::kdf;
pub use x25519::{Keypair, UnexpectedIdentity};
