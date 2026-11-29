//! Scan detection from the flows themselves (no model, no logs): a source that touches many different destination ports, or starts many connections
//! nobody answers, within a minute is scanning. Thresholds come from the dashboard (`config.l7`: `scan_ports`, `scan_silent`) and were chosen on a real
//! server's recordings: across 4,700 public sources the 99th percentile was 4 distinct ports and 2 unanswered flows per minute, while the scanners
//! made 12 to 59,000 ports and 10 to 44,000 unanswered flows per minute.
//!
//! Silent flow = at most two packets, none coming back. Only addresses the agent would act on get here (the sensor loop already skips this machine,
//! the LAN, resolvers and the dashboard allowlist). Memory per source is bounded and so is the table.

use std::collections::{HashMap, VecDeque};

use crate::flowmeter::{Ip, Key};
use crate::logwatch::{Detection, L7Config};

const MAX_SOURCES: usize = 50_000;
const MAX_FLOWS_PER_SOURCE: usize = 4096;
const REFIRE_AFTER: f64 = 600.0;

#[derive(Default)]
struct Src {
    /// (time, destination port, unanswered) for the flows inside the window, oldest first.
    flows: VecDeque<(f64, u16, bool)>,
    ports: HashMap<u16, u32>,
    silent: usize,
    fired_until: f64,
}

impl Src {
    fn drop_front(&mut self) {
        if let Some((_, p, silent)) = self.flows.pop_front() {
            if let Some(n) = self.ports.get_mut(&p) {
                *n -= 1;
                if *n == 0 {
                    self.ports.remove(&p);
                }
            }
            self.silent -= silent as usize;
        }
    }
}

#[derive(Default)]
pub struct ScanTracker {
    sources: HashMap<Ip, Src>,
}

impl ScanTracker {
    pub fn new() -> ScanTracker {
        ScanTracker::default()
    }

    pub fn tracked(&self) -> usize {
        self.sources.len()
    }

    /// One finished flow at time `t` (seconds): `features[1]` is its forward packet count and `features[2]` its backward packet count.
    pub fn observe(&mut self, cfg: &L7Config, key: &Key, features: &[f64; 45], t: f64) -> Option<Detection> {
        if !cfg.enabled {
            return None;
        }
        if self.sources.len() >= MAX_SOURCES {
            self.sources.retain(|_, s| s.flows.back().map_or(false, |&(last, _, _)| t - last <= cfg.window));
            if self.sources.len() >= MAX_SOURCES {
                self.sources.clear(); // a spoofed-source flood cannot grow the table without limit
            }
        }
        let silent = features[1] <= 2.0 && features[2] == 0.0;
        let s = self.sources.entry(key.src).or_default();
        s.flows.push_back((t, key.dport, silent));
        *s.ports.entry(key.dport).or_insert(0) += 1;
        s.silent += silent as usize;
        while s.flows.len() > MAX_FLOWS_PER_SOURCE || s.flows.front().map_or(false, |&(ts, _, _)| t - ts > cfg.window) {
            s.drop_front();
        }
        if t < s.fired_until {
            return None;
        }
        let (rule, reason) = if s.ports.len() >= cfg.scan_ports as usize {
            ("port-scan", format!("{} different destination ports in {} s", s.ports.len(), cfg.window as u32))
        } else if s.silent >= cfg.scan_silent as usize {
            ("syn-scan", format!("{} unanswered connection attempts in {} s", s.silent, cfg.window as u32))
        } else {
            return None;
        };
        s.fired_until = t + REFIRE_AFTER;
        Some(Detection { ip: key.src, rule, reason })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(src: Ip, dport: u16) -> Key {
        Key { src, dst: [152, 67, 7, 144], sport: 40000, dport, proto: 6 }
    }
    fn feats(fwd: f64, bwd: f64) -> [f64; 45] {
        let mut f = [0.0; 45];
        f[1] = fwd;
        f[2] = bwd;
        f
    }
    const A: Ip = [198, 51, 100, 1];
    const B: Ip = [198, 51, 100, 2];

    #[test]
    fn many_different_ports_in_a_minute_is_a_port_scan() {
        let cfg = L7Config::default(); // 15 ports
        let mut t = ScanTracker::new();
        let r: Vec<_> = (0..16).map(|i| t.observe(&cfg, &key(A, 1000 + i), &feats(3.0, 2.0), i as f64).map(|d| d.rule)).collect();
        assert!(r[..14].iter().all(|d| d.is_none()));
        assert_eq!(r[14], Some("port-scan"), "fires on the fifteenth distinct port, answered or not");
        assert_eq!(r[15], None, "then quiet about that source");
    }

    #[test]
    fn many_unanswered_connections_are_a_syn_scan_even_on_one_port() {
        let cfg = L7Config::default(); // 10 silent flows
        let mut t = ScanTracker::new();
        let r: Vec<_> = (0..12).map(|i| t.observe(&cfg, &key(A, 22), &feats(1.0, 0.0), i as f64).map(|d| (d.rule, d.reason))).collect();
        assert!(r[..9].iter().all(|d| d.is_none()));
        assert_eq!(r[9].as_ref().map(|d| d.0), Some("syn-scan"));
        assert!(r[9].as_ref().unwrap().1.contains("10 unanswered"));
    }

    #[test]
    fn normal_traffic_never_trips_it() {
        let cfg = L7Config::default();
        let mut t = ScanTracker::new();
        // a busy but ordinary client: thousands of answered flows to a few ports
        for i in 0..5000 {
            let port = [80, 443, 443, 443, 8080][i % 5];
            assert!(t.observe(&cfg, &key(A, port), &feats(8.0, 6.0), i as f64 * 0.01).is_none());
        }
        // a visitor whose connections are sometimes dropped: a few unanswered flows, spread out
        for i in 0..40 {
            assert!(t.observe(&cfg, &key(B, 443), &feats(1.0, 0.0), i as f64 * 30.0).is_none(), "one unanswered flow every 30 s is not a scan");
        }
    }

    #[test]
    fn the_window_slides_and_the_table_is_bounded() {
        let cfg = L7Config::default();
        let mut t = ScanTracker::new();
        // 9 silent flows, then a long pause: they have left the window, so the next ones start from zero
        for i in 0..9 {
            assert!(t.observe(&cfg, &key(A, 22), &feats(1.0, 0.0), i as f64).is_none());
        }
        assert!((0..9).all(|i| t.observe(&cfg, &key(A, 22), &feats(1.0, 0.0), 500.0 + i as f64).is_none()));
        for i in 0..(MAX_SOURCES as u32 + 3000) {
            let b = i.to_be_bytes();
            t.observe(&cfg, &key([203, b[1], b[2], b[3]], 80), &feats(5.0, 5.0), 1000.0);
        }
        assert!(t.tracked() <= MAX_SOURCES);
        assert!(ScanTracker::new().observe(&L7Config { enabled: false, ..Default::default() }, &key(A, 1), &feats(1.0, 0.0), 0.0).is_none());
    }
}
