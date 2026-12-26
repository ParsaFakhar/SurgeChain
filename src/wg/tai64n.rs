//! TAI64N timestamps, as used in the handshake initiation's `timestamp` field.

use std::time::{SystemTime, UNIX_EPOCH};

/// TAI64 label offset: 2^62 plus 10 leap seconds.
const TAI64_BASE: u64 = 0x4000_0000_0000_000A;

/// 12-byte big-endian `seconds || nanoseconds`.
pub fn tai64n() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    tai64n_at(now.as_secs(), now.subsec_nanos())
}

/// Deterministic form, for tests and for reproducing a recorded handshake.
pub fn tai64n_at(secs: u64, nanos: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&(TAI64_BASE + secs).to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_big_endian_seconds_then_nanos() {
        let t = tai64n_at(1_700_000_000, 123_456_789);
        assert_eq!(
            &t[..8],
            &(0x4000_0000_0000_000A_u64 + 1_700_000_000).to_be_bytes()
        );
        assert_eq!(&t[8..], &123_456_789u32.to_be_bytes());
    }

    #[test]
    fn monotonically_later_timestamps_compare_greater() {
        assert!(tai64n_at(2, 0) > tai64n_at(1, 999_999_999));
    }
}
