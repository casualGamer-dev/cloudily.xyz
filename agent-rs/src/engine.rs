//! The detection decision for one scored flow (port of `handle_flow` in cloudboot/agent.py), kept pure: it decides, the caller blocks and publishes.
//!
//! Per flow: score = max(model, volumetric heuristic); above the threshold it is an attack, the source's hit count goes up, and the engine says
//! whether to block it (not already blocked, not allowlisted) and whether to publish it (sharing on, enough hits, not published, not learned from a peer).

use std::collections::{HashMap, HashSet, VecDeque};

use crate::allowlist::Allowlist;
use crate::flowmeter::Ip;

pub type Features = [f64; 45];

const RECENT_PER_IP: usize = 30; // latest flows kept per source, attached to its report
const RECENT_IPS: usize = 2000;
const BENIGN_POOL: usize = 1500; // local benign flows used to guard fine-tuning; memory only, never shared
const HITS_PER_IP: usize = 64; // flagged-flow timestamps kept per source
const HITS_SOFT_CAP: usize = 20_000; // above this, sources with no recent hit are forgotten
const HITS_HARD_CAP: usize = 50_000; // a spoofed-source flood cannot grow the table past this

fn clock() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub threshold: f32,
    pub publish_min_hits: u32,
    /// A source is blocked only after this many flagged flows within `hit_window_sec`: one odd flow does not decide a block (per-source scoring).
    pub block_min_hits: u32,
    pub hit_window_sec: f64,
    /// Packet COUNT above which a flow is an attack whatever the model says. Rates are unusable: CIC flows can last microseconds.
    pub pkt_count_limit: f64,
    /// Tenant has opted in to sharing AND the chain is connected.
    pub publish_enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { threshold: 0.5, publish_min_hits: 2, block_min_hits: 1, hit_window_sec: 60.0, pkt_count_limit: 5000.0, publish_enabled: false }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub flows: u64,
    pub attacks: u64,
    pub ignored: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Outcome {
    pub malicious: bool,
    pub score: f32,
    pub block: bool,
    pub publish: bool,
}

#[derive(Default)]
struct Recent {
    flows: VecDeque<Features>,
    family: Option<String>, // attack family label when the source of the flows knows one (replay data)
}

pub struct Engine {
    pub cfg: Config,
    pub allow: Allowlist,
    pub counters: Counters,
    pub benign_pool: VecDeque<Features>,
    hits: HashMap<Ip, VecDeque<f64>>,
    recent: HashMap<Ip, Recent>,
    recent_order: VecDeque<Ip>,
    blocked: HashSet<Ip>,
    published: HashSet<Ip>,
    learned: HashSet<Ip>,
}

impl Engine {
    pub fn new(cfg: Config, allow: Allowlist) -> Engine {
        Engine {
            cfg,
            allow,
            counters: Counters::default(),
            benign_pool: VecDeque::new(),
            hits: HashMap::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
            blocked: HashSet::new(),
            published: HashSet::new(),
            learned: HashSet::new(),
        }
    }

    /// False for sources that are never acted on (this machine, the LAN, public resolvers): skip them before scoring so they cost nothing.
    pub fn should_score(&mut self, ip: Ip) -> bool {
        if self.allow.contains(ip) {
            self.counters.ignored += 1;
            false
        } else {
            true
        }
    }

    pub fn heuristic(&self, f: &Features) -> f32 {
        if f[1] + f[2] >= self.cfg.pkt_count_limit { 0.95 } else { 0.0 }
    }

    pub fn on_flow(&mut self, ip: Ip, f: &Features, model_score: f32) -> Outcome {
        self.on_flow_at(ip, f, model_score, clock())
    }

    /// `on_flow` with an explicit time (seconds), so tests need no sleeping.
    pub fn on_flow_at(&mut self, ip: Ip, f: &Features, model_score: f32, t: f64) -> Outcome {
        self.counters.flows += 1;
        let score = model_score.max(self.heuristic(f));
        let malicious = score > self.cfg.threshold;
        self.remember(ip, f);
        if !malicious {
            if self.benign_pool.len() == BENIGN_POOL {
                self.benign_pool.pop_front();
            }
            self.benign_pool.push_back(*f);
            return Outcome { malicious, score, block: false, publish: false };
        }
        self.counters.attacks += 1;
        if self.hits.len() >= HITS_SOFT_CAP {
            let w = self.cfg.hit_window_sec;
            self.hits.retain(|_, q| q.back().map_or(false, |&last| t - last <= w));
            if self.hits.len() >= HITS_HARD_CAP {
                self.hits.clear();
            }
        }
        let q = self.hits.entry(ip).or_default();
        q.push_back(t);
        if q.len() > HITS_PER_IP {
            q.pop_front();
        }
        while q.front().map_or(false, |&first| t - first > self.cfg.hit_window_sec) {
            q.pop_front(); // flagged flows older than the window no longer count
        }
        let hits = q.len() as u32;
        let allowed = self.allow.contains(ip);
        let block = !self.blocked.contains(&ip) && !allowed && hits >= self.cfg.block_min_hits;
        let publish = self.cfg.publish_enabled
            && hits >= self.cfg.publish_min_hits
            && !self.published.contains(&ip)
            && !allowed
            && !self.learned.contains(&ip);
        if publish {
            self.published.insert(ip); // claim first so bursts do not double-publish
        }
        Outcome { malicious, score, block, publish }
    }

    fn remember(&mut self, ip: Ip, f: &Features) {
        if !self.recent.contains_key(&ip) {
            self.recent_order.push_back(ip);
        }
        let q = &mut self.recent.entry(ip).or_default().flows;
        if q.len() == RECENT_PER_IP {
            q.pop_front();
        }
        q.push_back(*f);
        if self.recent.len() > RECENT_IPS {
            if let Some(old) = self.recent_order.pop_front() {
                self.recent.remove(&old);
            }
        }
    }

    /// The caller confirms the firewall accepted the block.
    pub fn mark_blocked(&mut self, ip: Ip) {
        self.blocked.insert(ip);
    }

    /// Unblock (TTL expiry or the dashboard): also forgets that a peer told us about it.
    pub fn unblock(&mut self, ip: Ip) {
        self.blocked.remove(&ip);
        self.learned.remove(&ip);
    }

    pub fn mark_learned(&mut self, ip: Ip) {
        self.learned.insert(ip);
    }

    /// Flagged flows from this source within the window, as of its last flagged flow.
    pub fn hits(&self, ip: Ip) -> u32 {
        self.hits.get(&ip).map_or(0, |q| q.len() as u32)
    }

    pub fn is_published(&self, ip: Ip) -> bool {
        self.published.contains(&ip)
    }

    /// A publish that failed can be tried again.
    pub fn unpublish(&mut self, ip: Ip) {
        self.published.remove(&ip);
    }

    pub fn recent_flows(&self, ip: Ip) -> impl Iterator<Item = &Features> {
        self.recent.get(&ip).into_iter().flat_map(|r| r.flows.iter())
    }

    /// Remember the first attack family label seen for this source (goes into its report).
    pub fn note_family(&mut self, ip: Ip, family: &str) {
        if let Some(r) = self.recent.get_mut(&ip) {
            r.family.get_or_insert_with(|| family.to_string());
        }
    }

    pub fn family(&self, ip: Ip) -> Option<&str> {
        self.recent.get(&ip).and_then(|r| r.family.as_deref())
    }

    pub fn is_blocked(&self, ip: Ip) -> bool {
        self.blocked.contains(&ip)
    }

    pub fn is_learned(&self, ip: Ip) -> bool {
        self.learned.contains(&ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATTACKER: Ip = [203, 0, 113, 77];
    fn flow(pkts: f64) -> Features {
        let mut f = [0.0; 45];
        f[1] = pkts;
        f
    }
    fn engine(publish: bool) -> Engine {
        Engine::new(Config { publish_enabled: publish, ..Default::default() }, Allowlist::default())
    }

    #[test]
    fn nothing_is_published_unless_sharing_is_on() {
        let mut e = engine(false);
        let outs: Vec<_> = (0..40).map(|_| e.on_flow(ATTACKER, &flow(10.0), 0.9)).collect();
        assert!(outs.iter().all(|o| o.malicious && !o.publish));
        assert!(e.hits(ATTACKER) >= 2 && !e.is_published(ATTACKER)); // detected but not published
        assert!(outs[0].block, "still blocked locally");
    }

    #[test]
    fn a_block_needs_enough_flagged_flows_within_the_window() {
        let mut e = Engine::new(Config { block_min_hits: 3, hit_window_sec: 60.0, ..Default::default() }, Allowlist::default());
        let b = |e: &mut Engine, t: f64| e.on_flow_at(ATTACKER, &flow(10.0), 0.9, t).block;
        assert!(!b(&mut e, 0.0) && !b(&mut e, 10.0), "two flagged flows are not enough");
        assert!(b(&mut e, 20.0), "the third within the window blocks");
        // spread out over more than the window: never enough
        let mut e = Engine::new(Config { block_min_hits: 3, hit_window_sec: 60.0, ..Default::default() }, Allowlist::default());
        assert!((0..10).all(|i| !b(&mut e, i as f64 * 40.0)), "flagged flows 40 s apart never reach 3 within 60 s");
        // an unflagged flow never counts
        let mut e = Engine::new(Config { block_min_hits: 2, ..Default::default() }, Allowlist::default());
        assert!(!e.on_flow_at(ATTACKER, &flow(10.0), 0.1, 0.0).block && !e.on_flow_at(ATTACKER, &flow(10.0), 0.1, 1.0).block && !b(&mut e, 2.0));
        assert!(b(&mut e, 3.0));
    }

    #[test]
    fn the_hit_table_stays_bounded_under_a_spoofed_source_flood() {
        let mut e = engine(false);
        for i in 0..(HITS_HARD_CAP as u32 + 5000) {
            let b = i.to_be_bytes(); // a different source every time
            e.on_flow_at([203, b[1], b[2], b[3]], &flow(10.0), 0.9, 0.0);
        }
        assert!(e.hits.len() <= HITS_HARD_CAP);
    }

    #[test]
    fn publishes_once_after_enough_hits() {
        let mut e = engine(true);
        let p: Vec<bool> = (0..6).map(|_| e.on_flow(ATTACKER, &flow(10.0), 0.9).publish).collect();
        assert_eq!(p, [false, true, false, false, false, false]); // hit 2 publishes, once
        e.unpublish(ATTACKER); // a failed upload may retry
        assert!(e.on_flow(ATTACKER, &flow(10.0), 0.9).publish);
    }

    #[test]
    fn peer_learned_sources_are_not_republished_until_unblocked() {
        let mut e = engine(true);
        e.mark_learned(ATTACKER);
        assert!((0..4).all(|_| !e.on_flow(ATTACKER, &flow(10.0), 0.9).publish));
        e.unblock(ATTACKER);
        let p: Vec<bool> = (0..2).map(|_| e.on_flow(ATTACKER, &flow(10.0), 0.9).publish).collect();
        assert_eq!(p, [true, false]); // hits kept counting while learned (now 5), so the first flow after the unblock publishes, once
    }

    #[test]
    fn blocks_only_once_and_never_the_allowlisted() {
        let mut e = engine(true);
        assert!(e.on_flow(ATTACKER, &flow(10.0), 0.9).block);
        e.mark_blocked(ATTACKER);
        assert!(!e.on_flow(ATTACKER, &flow(10.0), 0.9).block);
        let lan = [192, 168, 1, 9];
        let o = e.on_flow(lan, &flow(10.0), 0.99);
        assert!(o.malicious && !o.block && !o.publish);
        assert!(!e.should_score(lan) && e.counters.ignored == 1 && e.should_score(ATTACKER));
    }

    #[test]
    fn volumetric_heuristic_catches_what_the_model_misses() {
        let mut e = engine(false);
        let o = e.on_flow(ATTACKER, &flow(5000.0), 0.01);
        assert!(o.malicious && (o.score - 0.95).abs() < 1e-6);
        assert!(!e.on_flow(ATTACKER, &flow(4999.0), 0.01).malicious);
        assert_eq!((e.counters.flows, e.counters.attacks), (2, 1));
    }

    #[test]
    fn memory_is_bounded() {
        let mut e = engine(false);
        for i in 0..3000u32 {
            let ip = [100, (i >> 8) as u8, i as u8, 1];
            for _ in 0..50 {
                e.on_flow(ip, &flow(1.0), 0.1);
            }
        }
        assert_eq!(e.benign_pool.len(), BENIGN_POOL);
        assert!(e.recent.len() <= RECENT_IPS && e.recent_order.len() <= RECENT_IPS);
        assert!(e.recent_flows([100, 0, 0, 1]).count() == 0, "oldest sources are evicted");
        assert_eq!(e.recent_flows([100, 11, 183, 1]).count(), RECENT_PER_IP);
    }
}
