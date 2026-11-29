//! Packet parsing (port of cloudboot/sensor.py `parse_frame`). The Linux raw-socket reader is added on top of this.

use crate::flowmeter::{Ip, Key};

#[derive(Debug, PartialEq, Eq)]
pub struct Packet {
    pub key: Key,
    /// L4 payload length (from the IP header, so NIC padding and truncation do not matter)
    pub payload: u32,
    pub flags: u8,
}

/// Ethernet frame -> the flow key, payload size and TCP flags for IPv4 TCP/UDP; anything else is `None`.
/// Only the first ~100 bytes are read, so the capture socket can truncate each frame.
pub fn parse_frame(buf: &[u8]) -> Option<Packet> {
    let n = buf.len();
    let u16_at = |i: usize| (buf[i] as u16) << 8 | buf[i + 1] as u16;
    let mut off = 14;
    let mut ethertype = if n >= 14 { u16_at(12) } else { 0 };
    while (ethertype == 0x8100 || ethertype == 0x88A8) && n >= off + 4 {
        // 802.1Q / QinQ tags
        ethertype = u16_at(off + 2);
        off += 4;
    }
    if ethertype != 0x0800 || n < off + 20 || buf[off] >> 4 != 4 {
        return None;
    }
    let ihl = (buf[off] & 15) as usize * 4;
    let l4 = off + ihl;
    let proto = buf[off + 9];
    let frag = ((buf[off + 6] & 0x1F) as u16) << 8 | buf[off + 7] as u16;
    if ihl < 20 || frag != 0 || (proto != 6 && proto != 17) {
        return None; // non-first fragments carry no L4 header
    }
    let total = u16_at(off + 2) as i64;
    let (payload, flags) = if proto == 6 {
        if n < l4 + 20 {
            return None;
        }
        (total - ihl as i64 - (buf[l4 + 12] >> 4) as i64 * 4, buf[l4 + 13] & 0x3F)
    } else {
        if n < l4 + 8 {
            return None;
        }
        (total - ihl as i64 - 8, 0)
    };
    let ip = |i: usize| -> Ip { [buf[i], buf[i + 1], buf[i + 2], buf[i + 3]] };
    Some(Packet {
        key: Key { src: ip(off + 12), dst: ip(off + 16), sport: u16_at(l4), dport: u16_at(l4 + 2), proto },
        payload: payload.max(0) as u32,
        flags,
    })
}
