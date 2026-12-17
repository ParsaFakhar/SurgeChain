//! WireGuard wire formats.
//!
//! All multi-byte fields are little-endian. The message type occupies the low
//! byte of a 32-bit field; the other three bytes are reserved and must be zero.

use crate::{Error, Result};

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const TRANSPORT_MIN_LEN: usize = TRANSPORT_HEADER_LEN + 16; // header + Poly1305 tag

pub const TYPE_INITIATION: u8 = 1;
pub const TYPE_RESPONSE: u8 = 2;
pub const TYPE_COOKIE: u8 = 3;
pub const TYPE_TRANSPORT: u8 = 4;

/// Offsets inside an initiation message.
pub mod initiation_offset {
    pub const SENDER: usize = 4;
    pub const EPHEMERAL: usize = 8;
    pub const STATIC: usize = 40;
    pub const TIMESTAMP: usize = 88;
    pub const MAC1: usize = 116;
    pub const MAC2: usize = 132;
}

/// Offsets inside a response message.
pub mod response_offset {
    pub const SENDER: usize = 4;
    pub const RECEIVER: usize = 8;
    pub const EPHEMERAL: usize = 12;
    pub const EMPTY: usize = 44;
    pub const MAC1: usize = 60;
    pub const MAC2: usize = 76;
}

/// Offsets inside a cookie reply.
pub mod cookie_offset {
    pub const RECEIVER: usize = 4;
    pub const NONCE: usize = 8;
    pub const COOKIE: usize = 32;
}

/// Offsets inside a transport data packet (type 4).
pub mod transport_offset {
    pub const RECEIVER: usize = 4;
    pub const COUNTER: usize = 8;
    pub const PAYLOAD: usize = 16;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Initiation,
    Response,
    Cookie,
    Transport,
}

impl MessageType {
    pub fn of(packet: &[u8]) -> Option<MessageType> {
        match packet.first().copied()? {
            TYPE_INITIATION => Some(MessageType::Initiation),
            TYPE_RESPONSE => Some(MessageType::Response),
            TYPE_COOKIE => Some(MessageType::Cookie),
            TYPE_TRANSPORT => Some(MessageType::Transport),
            _ => None,
        }
    }
}

/// `[u32 type][u32 sender]` prefix shared by initiation and response.
fn header(kind: u8, index: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = kind;
    out[4..8].copy_from_slice(&index.to_le_bytes());
    out
}

pub fn write_u32_le(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn read_u32_le(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

pub fn read_u64_le(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

/// Build the transport data header: `[u32 type][u32 receiver][u64 counter]`.
pub fn transport_header(receiver: u32, counter: u64) -> [u8; TRANSPORT_HEADER_LEN] {
    let mut out = [0u8; TRANSPORT_HEADER_LEN];
    out[0] = TYPE_TRANSPORT;
    out[4..8].copy_from_slice(&receiver.to_le_bytes());
    out[8..16].copy_from_slice(&counter.to_le_bytes());
    out
}

/// A parsed type-4 packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportHeader {
    pub receiver: u32,
    pub counter: u64,
}

pub fn parse_transport(packet: &[u8]) -> Result<TransportHeader> {
    if packet.len() < TRANSPORT_MIN_LEN {
        return Err(Error::user(format!(
            "transport packet is {} bytes, minimum is {TRANSPORT_MIN_LEN}",
            packet.len()
        )));
    }
    if packet[0] != TYPE_TRANSPORT {
        return Err(Error::user(format!(
            "expected transport (4), got type {}",
            packet[0]
        )));
    }
    Ok(TransportHeader {
        receiver: read_u32_le(packet, 4),
        counter: read_u64_le(packet, 8),
    })
}

/// A parsed initiation, borrowed from the received buffer.
#[derive(Debug, Clone)]
pub struct Initiation {
    pub sender: u32,
    pub ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],
    pub encrypted_timestamp: [u8; 28],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

pub fn parse_initiation(packet: &[u8]) -> Result<Initiation> {
    if packet.len() != INITIATION_LEN {
        return Err(Error::user(format!(
            "initiation must be {INITIATION_LEN} bytes, got {}",
            packet.len()
        )));
    }
    if packet[0] != TYPE_INITIATION {
        return Err(Error::user(format!(
            "expected initiation (1), got type {}",
            packet[0]
        )));
    }
    let mut ephemeral = [0u8; 32];
    ephemeral
        .copy_from_slice(&packet[initiation_offset::EPHEMERAL..initiation_offset::EPHEMERAL + 32]);
    let mut encrypted_static = [0u8; 48];
    encrypted_static
        .copy_from_slice(&packet[initiation_offset::STATIC..initiation_offset::STATIC + 48]);
    let mut encrypted_timestamp = [0u8; 28];
    encrypted_timestamp
        .copy_from_slice(&packet[initiation_offset::TIMESTAMP..initiation_offset::TIMESTAMP + 28]);
    let mut mac1 = [0u8; 16];
    mac1.copy_from_slice(&packet[initiation_offset::MAC1..initiation_offset::MAC1 + 16]);
    let mut mac2 = [0u8; 16];
    mac2.copy_from_slice(&packet[initiation_offset::MAC2..initiation_offset::MAC2 + 16]);
    Ok(Initiation {
        sender: read_u32_le(packet, initiation_offset::SENDER),
        ephemeral,
        encrypted_static,
        encrypted_timestamp,
        mac1,
        mac2,
    })
}

/// Build an initiation message body (everything except `mac2`, which the caller
/// fills in once it knows whether a cookie is available).
pub fn build_initiation(
    sender: u32,
    ephemeral: &[u8; 32],
    encrypted_static: &[u8; 48],
    encrypted_timestamp: &[u8; 28],
) -> [u8; INITIATION_LEN] {
    let mut out = [0u8; INITIATION_LEN];
    out[..8].copy_from_slice(&header(TYPE_INITIATION, sender));
    out[initiation_offset::EPHEMERAL..initiation_offset::EPHEMERAL + 32].copy_from_slice(ephemeral);
    out[initiation_offset::STATIC..initiation_offset::STATIC + 48]
        .copy_from_slice(encrypted_static);
    out[initiation_offset::TIMESTAMP..initiation_offset::TIMESTAMP + 28]
        .copy_from_slice(encrypted_timestamp);
    out
}

/// Build a response message body.
pub fn build_response(
    sender: u32,
    receiver: u32,
    ephemeral: &[u8; 32],
    empty: &[u8; 16],
) -> [u8; RESPONSE_LEN] {
    let mut out = [0u8; RESPONSE_LEN];
    out[..8].copy_from_slice(&header(TYPE_RESPONSE, sender));
    write_u32_le(&mut out, response_offset::RECEIVER, receiver);
    out[response_offset::EPHEMERAL..response_offset::EPHEMERAL + 32].copy_from_slice(ephemeral);
    out[response_offset::EMPTY..response_offset::EMPTY + 16].copy_from_slice(empty);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_sizes_match_the_protocol() {
        assert_eq!(INITIATION_LEN, 4 + 4 + 32 + 48 + 28 + 16 + 16);
        assert_eq!(RESPONSE_LEN, 4 + 4 + 4 + 32 + 16 + 16 + 16);
        assert_eq!(COOKIE_LEN, 4 + 4 + 24 + 32);
    }

    #[test]
    fn initiation_round_trip() {
        let msg = build_initiation(0xdead_beef, &[1u8; 32], &[2u8; 48], &[3u8; 28]);
        assert_eq!(msg.len(), INITIATION_LEN);
        assert_eq!(msg[0], 1);
        let parsed = parse_initiation(&msg).unwrap();
        assert_eq!(parsed.sender, 0xdead_beef);
        assert_eq!(parsed.ephemeral, [1u8; 32]);
        assert_eq!(parsed.encrypted_static, [2u8; 48]);
        assert_eq!(parsed.encrypted_timestamp, [3u8; 28]);
        assert_eq!(parsed.mac1, [0u8; 16]);
    }

    #[test]
    fn wrong_length_or_type_is_rejected() {
        assert!(parse_initiation(&[1u8; 147]).is_err());
        let mut msg = build_initiation(1, &[0u8; 32], &[0u8; 48], &[0u8; 28]);
        msg[0] = 2;
        assert!(parse_initiation(&msg).is_err());
    }

    #[test]
    fn transport_header_layout() {
        let h = transport_header(0x0102_0304, 0x0a0b_0c0d_0e0f_1011);
        assert_eq!(h[0], 4);
        assert_eq!(&h[4..8], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&h[8..16], &[0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a]);
    }

    #[test]
    fn transport_parse_rejects_short_packets() {
        assert!(parse_transport(&[4u8; 31]).is_err());
        let mut pkt = vec![0u8; TRANSPORT_MIN_LEN];
        pkt[0] = 4;
        assert_eq!(parse_transport(&pkt).unwrap().counter, 0);
    }

    #[test]
    fn type_detection() {
        assert_eq!(MessageType::of(&[1]), Some(MessageType::Initiation));
        assert_eq!(MessageType::of(&[4]), Some(MessageType::Transport));
        assert_eq!(MessageType::of(&[5]), None);
        assert_eq!(MessageType::of(&[]), None);
    }
}
