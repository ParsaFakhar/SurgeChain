//! UDP-over-TCP framing: a u16 big-endian length prefix per datagram.
//!
//! This is the wire format of Mullvad's `udp-over-tcp` (tcp2udp) listener.
//! The decoder is incremental: TCP gives no message boundaries, so frames may
//! arrive split across reads or coalesced into one read. Both are normal.
//!
//! Zero-length frames are a protocol violation (audit D6: the Python reader
//! forwarded them to the last UDP peer). Here they are surfaced as errors and
//! the connection stays up; the caller counts them in `bad_frames`.

use crate::{Error, Result};

/// Largest payload a u16 prefix can describe.
pub const MAX_FRAME: usize = u16::MAX as usize;

/// Append `prefix || payload` to `out` (which is cleared first).
///
/// Empty and oversize payloads are rejected: WireGuard never sends an empty
/// datagram, and a length that does not fit the prefix would corrupt the stream.
pub fn encode(payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::user("refusing to frame an empty datagram"));
    }
    if payload.len() > MAX_FRAME {
        return Err(Error::user(format!(
            "datagram of {} bytes exceeds the {MAX_FRAME}-byte frame limit",
            payload.len()
        )));
    }
    out.clear();
    out.reserve(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Incremental frame decoder. Feed it whatever `read()` returned, then drain
/// [`Decoder::next_frame`] until it yields `None`.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// `None` = need more bytes. `Some(Ok(data))` = one complete datagram.
    /// `Some(Err(_))` = a zero-length frame was consumed and rejected.
    pub fn next_frame(&mut self) -> Option<Result<Vec<u8>>> {
        if self.buf.len() < 2 {
            return None;
        }
        let n = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + n {
            return None;
        }
        let payload = self.buf[2..2 + n].to_vec();
        self.buf.drain(..2 + n);
        if n == 0 {
            Some(Err(Error::user("zero-length frame rejected")))
        } else {
            Some(Ok(payload))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(payload: &[u8]) {
        let mut wire = Vec::new();
        encode(payload, &mut wire).unwrap();
        let mut dec = Decoder::new();
        dec.push(&wire);
        assert_eq!(dec.next_frame().unwrap().unwrap(), payload);
        assert!(dec.next_frame().is_none());
    }

    #[test]
    fn roundtrip_various_sizes() {
        roundtrip(b"x");
        roundtrip(&[0u8; 1280]);
        roundtrip(&[0xab; MAX_FRAME]);
    }

    #[test]
    fn a_frame_split_at_every_byte_boundary_reassembles() {
        let payload: Vec<u8> = (0..=255u8).cycle().take(600).collect();
        let mut wire = Vec::new();
        encode(&payload, &mut wire).unwrap();
        for split in 0..wire.len() {
            let mut dec = Decoder::new();
            dec.push(&wire[..split]);
            assert!(dec.next_frame().is_none(), "split {split}: premature frame");
            dec.push(&wire[split..]);
            assert_eq!(dec.next_frame().unwrap().unwrap(), payload, "split {split}");
            assert!(dec.next_frame().is_none());
        }
    }

    #[test]
    fn coalesced_frames_are_drained_in_order() {
        let mut wire = Vec::new();
        let mut one = Vec::new();
        for p in [b"aa".as_slice(), b"bbb", b"c"] {
            encode(p, &mut one).unwrap();
            wire.extend_from_slice(&one);
        }
        let mut dec = Decoder::new();
        dec.push(&wire);
        assert_eq!(dec.next_frame().unwrap().unwrap(), b"aa");
        assert_eq!(dec.next_frame().unwrap().unwrap(), b"bbb");
        assert_eq!(dec.next_frame().unwrap().unwrap(), b"c");
        assert!(dec.next_frame().is_none());
    }

    #[test]
    fn zero_length_frames_are_rejected_but_the_stream_continues() {
        let mut wire = vec![0u8, 0u8];
        let mut one = Vec::new();
        encode(b"after", &mut one).unwrap();
        wire.extend_from_slice(&one);
        let mut dec = Decoder::new();
        dec.push(&wire);
        assert!(dec.next_frame().unwrap().is_err());
        assert_eq!(dec.next_frame().unwrap().unwrap(), b"after");
    }

    #[test]
    fn empty_and_oversize_payloads_cannot_be_encoded() {
        let mut out = Vec::new();
        assert!(encode(b"", &mut out).is_err());
        assert!(encode(&[0u8; MAX_FRAME + 1], &mut out).is_err());
    }

    #[test]
    fn a_partial_prefix_waits_for_more_bytes() {
        let mut dec = Decoder::new();
        dec.push(&[0]);
        assert!(dec.next_frame().is_none());
        dec.push(&[5, b'h']);
        assert!(dec.next_frame().is_none());
        dec.push(b"ello");
        assert_eq!(dec.next_frame().unwrap().unwrap(), b"hello");
    }
}
