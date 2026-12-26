//! Routing downlink packets back to the right local UDP peer.
//!
//! Surge and a `verify` probe can share one shim. Replies must go to whoever
//! owns the WireGuard session index, not merely to the last packet's sender
//! (this preserves the Python `_learn` / `_route` semantics, including the
//! 64-entry cap with 32-entry batch eviction in insertion order).

use std::collections::HashMap;
use std::net::SocketAddr;

const MAX_PEERS: usize = 64;
const EVICT_BATCH: usize = 32;

#[derive(Default)]
pub struct PeerTable {
    last: Option<SocketAddr>,
    /// index -> (peer, insertion sequence). Re-learning an existing index keeps
    /// its sequence, matching Python dict insertion order.
    peers: HashMap<u32, (SocketAddr, u64)>,
    seq: u64,
}

impl PeerTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember the sender of an uplink packet. Handshake messages (types
    /// 1/2/3) carry the sender's session index at bytes 4..8.
    pub fn learn(&mut self, data: &[u8], addr: SocketAddr) {
        self.last = Some(addr);
        if data.len() >= 12 && matches!(data[0], 1..=3) {
            let idx = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            if let Some(entry) = self.peers.get_mut(&idx) {
                entry.0 = addr;
            } else {
                self.seq += 1;
                self.peers.insert(idx, (addr, self.seq));
                if self.peers.len() > MAX_PEERS {
                    let mut by_seq: Vec<(u64, u32)> =
                        self.peers.iter().map(|(&k, &(_, s))| (s, k)).collect();
                    by_seq.sort_unstable();
                    for (_, k) in by_seq.into_iter().take(EVICT_BATCH) {
                        self.peers.remove(&k);
                    }
                }
            }
        }
    }

    /// Pick the UDP peer a downlink packet belongs to. Responses and cookies
    /// (types 2/3) carry the receiver index at bytes 8..12; transport (type 4)
    /// at bytes 4..8. Unknown indices fall back to the last uplink sender.
    pub fn route(&self, payload: &[u8]) -> Option<SocketAddr> {
        if payload.len() >= 12 {
            let idx = match payload[0] {
                2 | 3 => Some(u32::from_le_bytes([
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                ])),
                4 => Some(u32::from_le_bytes([
                    payload[4], payload[5], payload[6], payload[7],
                ])),
                _ => None,
            };
            if let Some(idx) = idx {
                if let Some(&(addr, _)) = self.peers.get(&idx) {
                    return Some(addr);
                }
            }
        }
        self.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> SocketAddr {
        format!("127.0.0.1:{}", 40000 + n as u16).parse().unwrap()
    }

    fn initiation(sender: u32) -> Vec<u8> {
        let mut p = vec![0u8; 148];
        p[0] = 1;
        p[4..8].copy_from_slice(&sender.to_le_bytes());
        p
    }

    fn response(receiver: u32) -> Vec<u8> {
        let mut p = vec![0u8; 92];
        p[0] = 2;
        p[8..12].copy_from_slice(&receiver.to_le_bytes());
        p
    }

    fn transport(receiver: u32) -> Vec<u8> {
        let mut p = vec![0u8; 32];
        p[0] = 4;
        p[4..8].copy_from_slice(&receiver.to_le_bytes());
        p
    }

    #[test]
    fn replies_go_to_the_session_owner_not_the_last_sender() {
        let mut t = PeerTable::new();
        t.learn(&initiation(111), addr(1));
        t.learn(&initiation(222), addr(2));
        assert_eq!(t.route(&response(111)), Some(addr(1)));
        assert_eq!(t.route(&transport(222)), Some(addr(2)));
        assert_eq!(
            t.route(&transport(999)),
            Some(addr(2)),
            "fallback = last sender"
        );
    }

    #[test]
    fn short_or_unknown_packets_fall_back_to_the_last_sender() {
        let mut t = PeerTable::new();
        assert_eq!(t.route(&transport(1)), None);
        t.learn(b"short", addr(3));
        assert_eq!(t.route(&transport(1)), Some(addr(3)));
        assert_eq!(t.route(b""), Some(addr(3)));
    }

    #[test]
    fn relearning_an_index_moves_the_peer_but_keeps_insertion_order() {
        let mut t = PeerTable::new();
        t.learn(&initiation(1), addr(1));
        t.learn(&initiation(2), addr(2));
        t.learn(&initiation(1), addr(9));
        assert_eq!(t.route(&response(1)), Some(addr(9)));
        for i in 3..=66u32 {
            t.learn(&initiation(i), addr(i as u8));
        }
        // 65 entries triggered eviction of the 32 oldest insertions: 1 and 2
        // are gone even though 1 was re-learned (its position stayed first).
        assert_eq!(t.route(&response(1)), Some(addr(66)));
        assert_eq!(t.route(&response(2)), Some(addr(66)));
        assert_eq!(t.route(&response(66)), Some(addr(66)));
    }
}
