//! Noise IKpsk2 handshake, initiator side (plus a responder used by tests).
//!
//! Transcript, following the WireGuard whitepaper §5.4.2/§5.4.3:
//!
//! ```text
//! Ci = HASH(CONSTRUCTION)
//! Hi = HASH(Ci || IDENTIFIER)
//! Hi = HASH(Hi || Spub_r)
//! Ci = KDF1(Ci, Epub_i)                 Hi = HASH(Hi || Epub_i)
//! (Ci,k) = KDF2(Ci, DH(Epriv_i,Spub_r)) static = AEAD(k,0,Spub_i,Hi)
//! Hi = HASH(Hi || static)
//! (Ci,k) = KDF2(Ci, DH(Spriv_i,Spub_r)) ts     = AEAD(k,0,TAI64N,Hi)
//! Hi = HASH(Hi || ts)
//! mac1 = MAC(HASH("mac1----" || Spub_r), msg[0..116]);  mac2 = 0
//! ```
//!
//! Response handling uses Noise's `MixKeyAndHash` (`KDF3(Cr,Q)` → chain, τ, k),
//! then `Split()` = `KDF2(Cr, "")`.
//!
//! The Python version implemented this correctly but could not answer a cookie
//! reply (type 3); this one can, which matters because a flood-protected relay
//! answers with a cookie and the probe would otherwise report "no response".

use crate::crypto::{aead, blake2s, blake2s16_keyed, kdf, Keypair};
use crate::wg::message::{
    self, cookie_offset, initiation_offset, response_offset, COOKIE_LEN, INITIATION_LEN,
    RESPONSE_LEN, TRANSPORT_MIN_LEN,
};
use crate::{Error, Result};

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const MAC1_LABEL: &[u8] = b"mac1----";
pub const COOKIE_LABEL: &[u8] = b"cookie--";

/// The preshared key. No PSK is configured, so it is 32 zero bytes — this is
/// the standard "no PSK" encoding and must not be omitted.
const NO_PSK: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    InitiationSent,
    Established,
}

/// The initiating side of one WireGuard session.
pub struct Initiator {
    static_keypair: Keypair,
    peer_public: [u8; 32],
    ephemeral: Keypair,
    sender: u32,
    timestamp: [u8; 12],
    chain: [u8; 32],
    hash: [u8; 32],
    state: State,
    send_key: Option<[u8; 32]>,
    recv_key: Option<[u8; 32]>,
    remote_index: Option<u32>,
    highest_counter: u64,
    cookie: Option<[u8; 16]>,
    last_initiation: Option<[u8; INITIATION_LEN]>,
}

impl Initiator {
    /// Fresh session with random sender index and ephemeral key.
    pub fn new(static_keypair: Keypair, peer_public: [u8; 32]) -> Self {
        let mut sender_bytes = [0u8; 4];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut sender_bytes);
        let sender = u32::from_le_bytes(sender_bytes);
        Self::with_parts(
            static_keypair,
            peer_public,
            Keypair::generate(),
            sender,
            crate::wg::tai64n::tai64n(),
        )
    }

    /// Deterministic constructor: the caller supplies every random input.
    pub fn with_parts(
        static_keypair: Keypair,
        peer_public: [u8; 32],
        ephemeral: Keypair,
        sender: u32,
        timestamp: [u8; 12],
    ) -> Self {
        let mut chain = blake2s(CONSTRUCTION);
        let mut hash = blake2s(&[&chain[..], IDENTIFIER].concat());
        hash = blake2s(&[&hash[..], &peer_public].concat());
        Self {
            static_keypair,
            peer_public,
            ephemeral,
            sender,
            timestamp,
            chain,
            hash,
            state: State::Initial,
            send_key: None,
            recv_key: None,
            remote_index: None,
            highest_counter: 0,
            cookie: None,
            last_initiation: None,
        }
    }

    pub fn sender_index(&self) -> u32 {
        self.sender
    }

    pub fn remote_index(&self) -> Option<u32> {
        self.remote_index
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Build (and cache) the handshake initiation. Call again after
    /// [`Self::consume_cookie`] to get the same message with a valid `mac2`.
    pub fn initiation(&mut self) -> [u8; INITIATION_LEN] {
        // Re-mixing on a rebuild would corrupt the transcript, so the chain is
        // advanced exactly once and the resulting message is cached.
        if let Some(msg) = self.last_initiation {
            return self.with_mac2(msg);
        }

        let eph_pub = self.ephemeral.public();
        self.chain = kdf(&self.chain, &eph_pub, 1)[0];
        self.hash = blake2s(&[&self.hash[..], &eph_pub].concat());

        let dh1 = self.ephemeral.dh(&self.peer_public).expect("peer key is vetted by the server");
        let parts = kdf(&self.chain, &dh1, 2);
        self.chain = parts[0];
        let enc_static = aead::seal(&parts[1], 0, &self.static_keypair.public(), &self.hash);
        let enc_static: [u8; 48] = enc_static.try_into().expect("32-byte key + 16-byte tag");
        self.hash = blake2s(&[&self.hash[..], &enc_static].concat());

        let dh2 = self.static_keypair.dh(&self.peer_public).expect("peer key is vetted by the server");
        let parts = kdf(&self.chain, &dh2, 2);
        self.chain = parts[0];
        let enc_ts = aead::seal(&parts[1], 0, &self.timestamp, &self.hash);
        let enc_ts: [u8; 28] = enc_ts.try_into().expect("12-byte timestamp + 16-byte tag");
        self.hash = blake2s(&[&self.hash[..], &enc_ts].concat());

        let mut msg = message::build_initiation(self.sender, &eph_pub, &enc_static, &enc_ts);
        let mac1_key = blake2s(&[MAC1_LABEL, &self.peer_public].concat());
        let mac1 = blake2s16_keyed(&mac1_key, &msg[..initiation_offset::MAC1]);
        msg[initiation_offset::MAC1..initiation_offset::MAC2].copy_from_slice(&mac1);

        self.last_initiation = Some(msg);
        self.state = State::InitiationSent;
        self.with_mac2(msg)
    }

    /// Fill in `mac2` from the cached cookie, if we have one.
    fn with_mac2(&self, mut msg: [u8; INITIATION_LEN]) -> [u8; INITIATION_LEN] {
        if let Some(cookie) = self.cookie {
            let mac2 = blake2s16_keyed(&cookie, &msg[..initiation_offset::MAC2]);
            msg[initiation_offset::MAC2..].copy_from_slice(&mac2);
        }
        msg
    }

    /// Try to consume a cookie reply (type 3). Returns true when the packet was
    /// addressed to this session and the cookie was accepted.
    pub fn consume_cookie(&mut self, packet: &[u8]) -> Result<bool> {
        if packet.len() != COOKIE_LEN || packet[0] != message::TYPE_COOKIE {
            return Ok(false);
        }
        if message::read_u32_le(packet, cookie_offset::RECEIVER) != self.sender {
            return Ok(false);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&packet[cookie_offset::NONCE..cookie_offset::NONCE + 24]);
        let key = blake2s(&[COOKIE_LABEL, &self.static_keypair.public()].concat());
        let ad = message::read_u32_le(packet, cookie_offset::RECEIVER).to_le_bytes();

        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
        let cipher = XChaCha20Poly1305::new((&key).into());
        let plaintext = cipher
            .decrypt(
                chacha20poly1305::XNonce::from_slice(&nonce),
                Payload { msg: &packet[cookie_offset::COOKIE..], aad: &ad },
            )
            .map_err(|_| Error::user("cookie reply failed authentication"))?;
        if plaintext.len() != 16 {
            return Err(Error::user(format!(
                "cookie reply decrypted to {} bytes, expected 16",
                plaintext.len()
            )));
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&plaintext);
        self.cookie = Some(cookie);
        Ok(true)
    }

    /// Consume a handshake response. Returns true when the session is ready for
    /// transport traffic.
    pub fn consume_response(&mut self, packet: &[u8]) -> Result<bool> {
        if packet.len() != RESPONSE_LEN || packet[0] != message::TYPE_RESPONSE {
            return Ok(false);
        }
        if message::read_u32_le(packet, response_offset::RECEIVER) != self.sender {
            return Ok(false);
        }
        let mut peer_eph = [0u8; 32];
        peer_eph.copy_from_slice(&packet[response_offset::EPHEMERAL..response_offset::EPHEMERAL + 32]);
        let empty = &packet[response_offset::EMPTY..response_offset::EMPTY + 16];

        let mut chain = kdf(&self.chain, &peer_eph, 1)[0];
        let mut hash = blake2s(&[&self.hash[..], &peer_eph].concat());

        let dh1 = self.ephemeral
            .dh(&peer_eph)
            .map_err(|e| Error::user(format!("response ephemeral key rejected: {e}")))?;
        chain = kdf(&chain, &dh1, 1)[0];

        let dh2 = self.static_keypair
            .dh(&peer_eph)
            .map_err(|e| Error::user(format!("response ephemeral key rejected: {e}")))?;
        chain = kdf(&chain, &dh2, 1)[0];

        // Noise MixKeyAndHash: KDF3(Cr, Q) -> (Cr, τ, k)
        let parts = kdf(&chain, &NO_PSK, 3);
        chain = parts[0];
        let tau = parts[1];
        let key = parts[2];
        hash = blake2s(&[&hash[..], &tau].concat());

        // The response carries an empty payload, authenticated against the hash.
        if aead::open(&key, 0, empty, &hash).is_err() {
            return Err(Error::user("handshake response failed authentication"));
        }
        hash = blake2s(&[&hash[..], empty].concat());

        let split = kdf(&chain, b"", 2);
        self.send_key = Some(split[0]);
        self.recv_key = Some(split[1]);
        self.chain = chain;
        self.hash = hash;
        self.remote_index = Some(message::read_u32_le(packet, response_offset::SENDER));
        self.state = State::Established;
        Ok(true)
    }

    /// Encrypt one inner IP packet. Increments the nonce counter.
    pub fn seal_transport(&mut self, inner: &[u8]) -> Result<Vec<u8>> {
        let (Some(key), Some(remote)) = (self.send_key, self.remote_index) else {
            return Err(Error::user("transport write before the handshake completed"));
        };
        let counter = self.highest_counter;
        let mut out = Vec::with_capacity(TRANSPORT_MIN_LEN + inner.len());
        out.extend_from_slice(&message::transport_header(remote, counter));
        out.extend_from_slice(&aead::seal(&key, counter, inner, b""));
        self.highest_counter += 1;
        Ok(out)
    }

    /// Decrypt one transport packet. Returns `Ok(None)` for packets that must be
    /// ignored (wrong session, replayed counter) and an error only for packets
    /// that claim to be ours and fail authentication.
    pub fn open_transport(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(key) = self.recv_key else { return Ok(None) };
        if packet.len() < TRANSPORT_MIN_LEN || packet[0] != message::TYPE_TRANSPORT {
            return Ok(None);
        }
        let header = message::parse_transport(packet)?;
        if Some(header.receiver) != self.remote_index && header.receiver != self.sender {
            return Ok(None);
        }
        if header.counter <= self.highest_counter && self.highest_counter != 0 {
            return Ok(None); // replay window: strictly increasing counters
        }
        let plaintext = aead::open(&key, header.counter, &packet[16..], b"")?;
        self.highest_counter = header.counter;
        Ok(Some(plaintext))
    }
}

/// Responder, used by the protocol tests and by the integration tests.
///
/// This is *not* used in production — Surge runs the real tunnel — but having a
/// spec-derived counterparty means the initiator is checked against the
/// transcript rather than against itself.
pub struct Responder {
    pub static_keypair: Keypair,
    ephemeral: Keypair,
    sender: u32,
    chain: [u8; 32],
    hash: [u8; 32],
    pub peer_static: Option<[u8; 32]>,
    pub peer_timestamp: Option<[u8; 12]>,
    pub send_key: Option<[u8; 32]>,
    pub recv_key: Option<[u8; 32]>,
    pub initiator_index: Option<u32>,
    counter: u64,
}

impl Responder {
    pub fn new(static_keypair: Keypair) -> Self {
        let mut sender_bytes = [0u8; 4];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut sender_bytes);
        Self::with_sender(static_keypair, Keypair::generate(), u32::from_le_bytes(sender_bytes))
    }

    pub fn with_sender(static_keypair: Keypair, ephemeral: Keypair, sender: u32) -> Self {
        Self {
            static_keypair,
            ephemeral,
            sender,
            chain: blake2s(CONSTRUCTION),
            hash: [0u8; 32],
            peer_static: None,
            peer_timestamp: None,
            send_key: None,
            recv_key: None,
            initiator_index: None,
            counter: 0,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.static_keypair.public()
    }

    /// Validate and answer an initiation. Returns the 92-byte response.
    pub fn consume_initiation(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        let parsed = message::parse_initiation(packet)?;
        if parsed.sender == 0 {
            return Err(Error::user("initiator sender index is zero"));
        }

        // Fresh transcript per handshake.
        let mut chain = blake2s(CONSTRUCTION);
        let mut hash = blake2s(&[&chain[..], IDENTIFIER].concat());
        hash = blake2s(&[&hash[..], &self.static_keypair.public()].concat());

        // mac1 must authenticate the message against our public key.
        let mac1_key = blake2s(&[MAC1_LABEL, &self.static_keypair.public()].concat());
        let want = blake2s16_keyed(&mac1_key, &packet[..initiation_offset::MAC1]);
        if want != parsed.mac1 {
            return Err(Error::user("initiation mac1 is invalid"));
        }

        chain = kdf(&chain, &parsed.ephemeral, 1)[0];
        hash = blake2s(&[&hash[..], &parsed.ephemeral].concat());

        let dh1 = self.ephemeral
            .dh(&parsed.ephemeral)
            .map_err(|e| Error::user(format!("initiator ephemeral key rejected: {e}")))?;
        let parts = kdf(&chain, &dh1, 2);
        chain = parts[0];
        let peer_static: [u8; 32] = aead::open(&parts[1], 0, &parsed.encrypted_static, &hash)?
            .try_into()
            .map_err(|_| Error::user("decrypted static key is not 32 bytes"))?;
        hash = blake2s(&[&hash[..], &parsed.encrypted_static].concat());

        let dh2 = self.static_keypair
            .dh(&peer_static)
            .map_err(|e| Error::user(format!("initiator static key rejected: {e}")))?;
        let parts = kdf(&chain, &dh2, 2);
        chain = parts[0];
        let ts: [u8; 12] = aead::open(&parts[1], 0, &parsed.encrypted_timestamp, &hash)?
            .try_into()
            .map_err(|_| Error::user("decrypted timestamp is not 12 bytes"))?;
        hash = blake2s(&[&hash[..], &parsed.encrypted_timestamp].concat());

        // Response: mix our ephemeral, then both DHs.
        let eph_pub = self.ephemeral.public();
        chain = kdf(&chain, &eph_pub, 1)[0];
        hash = blake2s(&[&hash[..], &eph_pub].concat());

        let dh3 = self.ephemeral
            .dh(&parsed.ephemeral)
            .map_err(|e| Error::user(format!("initiator ephemeral key rejected: {e}")))?;
        chain = kdf(&chain, &dh3, 1)[0];

        let dh4 = self.ephemeral
            .dh(&peer_static)
            .map_err(|e| Error::user(format!("initiator static key rejected: {e}")))?;
        chain = kdf(&chain, &dh4, 1)[0];

        let parts = kdf(&chain, &NO_PSK, 3);
        chain = parts[0];
        let tau = parts[1];
        let key = parts[2];
        hash = blake2s(&[&hash[..], &tau].concat());

        let empty = aead::seal(&key, 0, b"", &hash);
        let empty: [u8; 16] = empty.try_into().expect("empty plaintext + tag");
        hash = blake2s(&[&hash[..], &empty].concat());

        let split = kdf(&chain, b"", 2);
        self.send_key = Some(split[1]);
        self.recv_key = Some(split[0]);
        self.chain = chain;
        self.hash = hash;
        self.peer_static = Some(peer_static);
        self.peer_timestamp = Some(ts);
        self.initiator_index = Some(parsed.sender);

        let mut msg = message::build_response(self.sender, parsed.sender, &eph_pub, &empty);
        let mac1 = blake2s16_keyed(&mac1_key, &msg[..response_offset::MAC1]);
        msg[response_offset::MAC1..response_offset::MAC2].copy_from_slice(&mac1);
        Ok(msg.to_vec())
    }

    pub fn seal_transport(&mut self, inner: &[u8]) -> Result<Vec<u8>> {
        let (Some(key), Some(remote)) = (self.send_key, self.initiator_index) else {
            return Err(Error::user("responder has no session"));
        };
        let mut out = Vec::with_capacity(TRANSPORT_MIN_LEN + inner.len());
        out.extend_from_slice(&message::transport_header(remote, self.counter));
        out.extend_from_slice(&aead::seal(&key, self.counter, inner, b""));
        self.counter += 1;
        Ok(out)
    }

    pub fn open_transport(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(key) = self.recv_key else { return Ok(None) };
        if packet.len() < TRANSPORT_MIN_LEN || packet[0] != message::TYPE_TRANSPORT {
            return Ok(None);
        }
        let header = message::parse_transport(packet)?;
        Ok(Some(aead::open(&key, header.counter, &packet[16..], b"")?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn session() -> (Initiator, Responder) {
        let responder_static = Keypair::generate();
        let responder_pub = responder_static.public();
        let mut responder =
            Responder::with_sender(responder_static, Keypair::generate(), 0x0102_0304);
        let mut ini = Initiator::new(Keypair::generate(), responder_pub);
        let init = ini.initiation();
        let resp = responder.consume_initiation(&init).expect("responder accepts initiation");
        assert!(ini.consume_response(&resp).expect("initiator accepts response"));
        (ini, responder)
    }

    /// Byte-for-byte reproduction of a handshake generated by the Python
    /// implementation (recorded from `legacy/surgechain.py` with a fixed
    /// ephemeral key, sender index and timestamp). Any deviation in the
    /// transcript, the KDF or the MAC ordering breaks this test.
    #[test]
    fn initiation_matches_the_python_reference_byte_for_byte() {
        let static_priv: [u8; 32] = core::array::from_fn(|i| i as u8);
        let peer_priv: [u8; 32] = core::array::from_fn(|i| (i as u8) + 32);
        let peer_pub = Keypair::from_secret(peer_priv).public();
        assert_eq!(
            hex(&peer_pub),
            "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        );

        let mut ini = Initiator::with_parts(
            Keypair::from_secret(static_priv),
            peer_pub,
            Keypair::from_secret([0x11u8; 32]),
            0x1111_1111,
            crate::wg::tai64n::tai64n_at(1_700_000_000, 123_456_789),
        );
        let msg = ini.initiation();

        let expected = concat!(
            "01000000111111117b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
            "ca9c8e17e321e683d216fd2f8473b8dd5ef4302483ca6f27f4e6abb516c9e00812f3",
            "8009b5b6dc246cb2ecef6f60c3d05505458133d9801df6fae54f5b2d322d1617693a1e70",
            "cbf87a4ab39fd2c88bb4b656a443c2c7b530d48a8588",
            "00000000000000000000000000000000"
        );
        assert_eq!(hex(&msg), expected);
        assert_eq!(msg.len(), INITIATION_LEN);
    }

    /// The initiator and a responder derived independently from the whitepaper
    /// must agree on the transport keys in both directions.
    #[test]
    fn handshake_completes_and_transport_keys_agree() {
        let (mut ini, mut responder) = session();
        assert!(ini.is_established());

        let inner = b"\x45\x00\x00\x14 fake ipv4 packet";
        let up = ini.seal_transport(inner).unwrap();
        assert_eq!(responder.open_transport(&up).unwrap().unwrap(), inner);

        let down = responder.seal_transport(b"reply").unwrap();
        assert_eq!(ini.open_transport(&down).unwrap().unwrap(), b"reply");
    }

    #[test]
    fn responder_sees_the_initiators_static_key() {
        let responder_static = Keypair::generate();
        let responder_pub = responder_static.public();
        let mut responder =
            Responder::with_sender(responder_static, Keypair::generate(), 0x0102_0304);

        let initiator_static = Keypair::generate();
        let initiator_pub = initiator_static.public();
        let mut ini = Initiator::new(initiator_static, responder_pub);
        let init = ini.initiation();
        responder.consume_initiation(&init).unwrap();
        assert_eq!(responder.peer_static.unwrap(), initiator_pub);
        assert_eq!(ini.remote_index(), Some(0x0102_0304));
    }

    #[test]
    fn responder_recovers_the_timestamp() {
        let responder_static = Keypair::generate();
        let mut responder = Responder::with_sender(responder_static.clone(), Keypair::generate(), 1);
        let mut ini = Initiator::with_parts(
            Keypair::generate(),
            responder_static.public(),
            Keypair::generate(),
            5,
            crate::wg::tai64n::tai64n_at(123, 456),
        );
        let init = ini.initiation();
        responder.consume_initiation(&init).unwrap();
        assert_eq!(responder.peer_timestamp.unwrap(), crate::wg::tai64n::tai64n_at(123, 456));
    }

    #[test]
    fn forged_mac1_is_rejected() {
        let responder_static = Keypair::generate();
        let mut responder =
            Responder::with_sender(responder_static.clone(), Keypair::generate(), 0x0a0b_0c0d);
        let mut ini = Initiator::new(Keypair::generate(), responder_static.public());
        let mut init = ini.initiation();
        init[initiation_offset::STATIC] ^= 0xff;
        let err = responder.consume_initiation(&init).unwrap_err();
        assert!(err.to_string().contains("mac1"), "{err}");
    }

    #[test]
    fn a_tampered_response_is_rejected() {
        let responder_static = Keypair::generate();
        let mut responder =
            Responder::with_sender(responder_static.clone(), Keypair::generate(), 7);
        let mut ini = Initiator::new(Keypair::generate(), responder_static.public());
        let init = ini.initiation();
        let mut resp = responder.consume_initiation(&init).unwrap();
        resp[response_offset::EMPTY] ^= 0x01;
        assert!(ini.consume_response(&resp).is_err());
    }

    #[test]
    fn a_response_for_another_session_is_ignored() {
        let responder_static = Keypair::generate();
        let mut responder =
            Responder::with_sender(responder_static.clone(), Keypair::generate(), 7);
        let mut ini = Initiator::new(Keypair::generate(), responder_static.public());
        let init = ini.initiation();
        let mut resp = responder.consume_initiation(&init).unwrap();
        message::write_u32_le(&mut resp, response_offset::RECEIVER, 0xdead_beef);
        assert!(!ini.consume_response(&resp).unwrap());
    }

    #[test]
    fn replayed_transport_packets_are_dropped() {
        let (mut ini, mut responder) = session();
        let down = responder.seal_transport(b"one").unwrap();
        assert_eq!(ini.open_transport(&down).unwrap().unwrap(), b"one");
        assert!(ini.open_transport(&down).unwrap().is_none(), "replay must be dropped");
    }

    /// A cookie reply must let the initiator rebuild the same initiation with a
    /// valid mac2, which is what a flood-protected relay requires.
    #[test]
    fn cookie_reply_upgrades_the_initiation() {
        let responder_static = Keypair::generate();
        let responder_pub = responder_static.public();
        let ini_static = Keypair::generate();
        let ini_pub = ini_static.public();
        let mut ini = Initiator::new(ini_static, responder_pub);
        let first = ini.initiation();
        assert_eq!(&first[initiation_offset::MAC2..], &[0u8; 16]);

        // Server side: mint a cookie and encrypt it to the initiator's static key.
        let cookie = [0x5au8; 16];
        let key = blake2s(&[COOKIE_LABEL, &ini_pub].concat());
        let nonce = [0x3cu8; 24];
        let ad = ini.sender_index().to_le_bytes();
        let ciphertext = {
            use chacha20poly1305::aead::{Aead, Payload};
            use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
            let c = XChaCha20Poly1305::new((&key).into());
            c.encrypt(
                chacha20poly1305::XNonce::from_slice(&nonce),
                Payload { msg: &cookie, aad: &ad },
            )
            .unwrap()
        };
        let mut reply = vec![0u8; COOKIE_LEN];
        reply[0] = message::TYPE_COOKIE;
        message::write_u32_le(&mut reply, cookie_offset::RECEIVER, ini.sender_index());
        reply[cookie_offset::NONCE..cookie_offset::NONCE + 24].copy_from_slice(&nonce);
        reply[cookie_offset::COOKIE..].copy_from_slice(&ciphertext);

        assert!(ini.consume_cookie(&reply).unwrap());
        let second = ini.initiation();
        assert_eq!(&second[..initiation_offset::MAC2], &first[..initiation_offset::MAC2]);
        assert_ne!(&second[initiation_offset::MAC2..], &[0u8; 16]);
        let want = blake2s16_keyed(&cookie, &second[..initiation_offset::MAC2]);
        assert_eq!(&second[initiation_offset::MAC2..], &want);
    }

    #[test]
    fn a_cookie_for_another_session_is_ignored() {
        let mut ini = Initiator::new(Keypair::generate(), Keypair::generate().public());
        let mut reply = vec![0u8; COOKIE_LEN];
        reply[0] = message::TYPE_COOKIE;
        message::write_u32_le(&mut reply, cookie_offset::RECEIVER, ini.sender_index() ^ 1);
        assert!(!ini.consume_cookie(&reply).unwrap());
    }

    #[test]
    fn transport_before_handshake_is_an_error() {
        let mut ini = Initiator::new(Keypair::generate(), Keypair::generate().public());
        assert!(ini.seal_transport(b"x").is_err());
        assert!(ini.open_transport(&[4u8; 32]).unwrap().is_none());
    }

    #[test]
    fn transport_counters_increase_per_packet() {
        let (mut ini, _responder) = session();
        let a = ini.seal_transport(b"a").unwrap();
        let b = ini.seal_transport(b"b").unwrap();
        assert_eq!(message::parse_transport(&a).unwrap().counter, 0);
        assert_eq!(message::parse_transport(&b).unwrap().counter, 1);
    }

    #[test]
    fn an_initiation_is_not_re_mixed_when_called_twice() {
        let responder_static = Keypair::generate();
        let mut ini = Initiator::new(Keypair::generate(), responder_static.public());
        let a = ini.initiation();
        let b = ini.initiation();
        assert_eq!(a, b, "calling initiation twice must be idempotent");
    }
}
