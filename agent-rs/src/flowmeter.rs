//! Bidirectional flow meter producing the 45 CIC-DDoS2019 style features (port of cloudboot/flowmeter.py).
//!
//! Times are microseconds, lengths are L4 payload bytes, fwd = direction of the flow's first packet, std is the sample std, empty stats are 0.
//! Memory is bounded: statistics are running accumulators (O(1) per flow) and at most `max_flows` flows are tracked.

use std::collections::HashMap;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

pub type Ip = [u8; 4];

/// Feature order the model was trained with (models/cloudboot_meta.json `features`; a test keeps the two in step).
pub const FEATURE_NAMES: [&str; 45] = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Fwd Packets Length Total", "Bwd Packets Length Total", "Fwd Packet Length Max",
    "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean",
    "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags",
    "Fwd Packets/s", "Bwd Packets/s", "Packet Length Min",
    "Packet Length Max", "Packet Length Mean", "Packet Length Std",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Down/Up Ratio", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    pub src: Ip,
    pub dst: Ip,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
}

impl Key {
    fn reversed(&self) -> Key {
        Key { src: self.dst, dst: self.src, sport: self.dport, dport: self.sport, proto: self.proto }
    }
}

/// Running count / sum / mean / sample variance (Welford) / max / min.
#[derive(Clone, Copy, Default, Debug)]
pub struct Acc {
    pub n: u64,
    pub total: f64,
    mean: f64,
    m2: f64,
    mx: f64,
    mn: f64,
}

impl Acc {
    pub fn add(&mut self, x: f64) {
        self.n += 1;
        self.total += x;
        let d = x - self.mean;
        self.mean += d / self.n as f64;
        self.m2 += d * (x - self.mean);
        if self.n == 1 || x > self.mx {
            self.mx = x;
        }
        if self.n == 1 || x < self.mn {
            self.mn = x;
        }
    }

    /// mean, std (sample), max, min; zeros when empty.
    pub fn stats(&self) -> (f64, f64, f64, f64) {
        if self.n == 0 {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let sd = if self.n > 1 { (self.m2 / (self.n - 1) as f64).sqrt() } else { 0.0 };
        (self.mean, sd, self.mx, self.mn)
    }
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub key: Key,
    start: f64,
    last: f64,
    fwd_len: Acc,
    bwd_len: Acc,
    all_len: Acc,
    fwd_iat: Acc,
    bwd_iat: Acc,
    all_iat: Acc,
    last_fwd: Option<f64>,
    last_bwd: Option<f64>,
    flags: [u32; 6], // fin syn rst psh ack urg
    fwd_psh: u32,
    closed: bool,
}

impl Flow {
    /// When the flow's first packet was seen (microseconds since the epoch).
    pub fn start_us(&self) -> f64 {
        self.start
    }

    fn new(key: Key, ts_us: f64) -> Flow {
        Flow {
            key,
            start: ts_us,
            last: ts_us,
            fwd_len: Acc::default(),
            bwd_len: Acc::default(),
            all_len: Acc::default(),
            fwd_iat: Acc::default(),
            bwd_iat: Acc::default(),
            all_iat: Acc::default(),
            last_fwd: None,
            last_bwd: None,
            flags: [0; 6],
            fwd_psh: 0,
            closed: false,
        }
    }

    fn add(&mut self, ts_us: f64, size: f64, fwd: bool, flags: u8) {
        if self.all_len.n > 0 {
            self.all_iat.add(ts_us - self.last); // `last` is the previous packet's timestamp
        }
        self.all_len.add(size);
        if fwd {
            self.fwd_len.add(size);
            if let Some(p) = self.last_fwd {
                self.fwd_iat.add(ts_us - p);
            }
            self.last_fwd = Some(ts_us);
        } else {
            self.bwd_len.add(size);
            if let Some(p) = self.last_bwd {
                self.bwd_iat.add(ts_us - p);
            }
            self.last_bwd = Some(ts_us);
        }
        self.last = ts_us;
        if flags != 0 {
            for (i, bit) in [FIN, SYN, RST, PSH, ACK, URG].into_iter().enumerate() {
                if flags & bit != 0 {
                    self.flags[i] += 1;
                }
            }
            if fwd && flags & PSH != 0 {
                self.fwd_psh += 1;
            }
            if flags & (FIN | RST) != 0 {
                self.closed = true;
            }
        }
    }

    /// The 45 features in `FEATURE_NAMES` order.
    pub fn features(&self) -> [f64; 45] {
        let (nf, nb) = (self.fwd_len.n, self.bwd_len.n);
        let dur = (self.last - self.start).max(0.0); // us
        let sec = dur / 1e6;
        let rate = |x: f64| if sec > 0.0 { x / sec } else { 0.0 };
        let (fm, fs, fx, fn_) = self.fwd_len.stats();
        let (bm, bs, bx, bn) = self.bwd_len.stats();
        let (pm, ps, px, pn) = self.all_len.stats();
        let (aim, ais, aix, ain) = self.all_iat.stats();
        let (fim, fis, fix, fin_) = self.fwd_iat.stats();
        let (bim, bis, bix, bin_) = self.bwd_iat.stats();
        let (ft, bt) = (self.fwd_len.total, self.bwd_len.total);
        let [fin, syn, rst, psh, ack, urg] = self.flags.map(|x| x as f64);
        [
            dur, nf as f64, nb as f64,
            ft, bt, fx,
            fn_, fm, fs,
            bx, bn, bm,
            bs, rate(ft + bt), rate((nf + nb) as f64),
            aim, ais, aix,
            ain, self.fwd_iat.total, fim,
            fis, fix, fin_,
            self.bwd_iat.total, bim, bis,
            bix, bin_, self.fwd_psh as f64,
            rate(nf as f64), rate(nb as f64), pn,
            px, pm, ps,
            fin, syn, rst,
            psh, ack, urg,
            if nf > 0 { (nb / nf) as f64 } else { 0.0 }, fm, bm,
        ]
    }
}

/// Feed packets with `add`; call `expire` periodically to collect finished flows.
///
/// A flow ends on FIN/RST, after `idle` seconds of silence, or is cut after `max_active` seconds (so a long-running flood is scored while it is
/// still happening). Packets that would start a flow beyond `max_flows` are counted in `rejected`.
pub struct FlowMeter {
    flows: HashMap<Key, Flow>,
    pub idle: f64,
    pub max_active: f64,
    pub max_flows: usize,
    pub rejected: u64,
}

impl Default for FlowMeter {
    fn default() -> Self {
        FlowMeter { flows: HashMap::new(), idle: 3.0, max_active: 5.0, max_flows: 50_000, rejected: 0 }
    }
}

impl FlowMeter {
    pub fn with_max_flows(max_flows: usize) -> FlowMeter {
        FlowMeter { max_flows, ..Default::default() }
    }

    pub fn active(&self) -> usize {
        self.flows.len()
    }

    /// `ts` is seconds (float), `size` the L4 payload length.
    pub fn add(&mut self, key: Key, size: u32, flags: u8, ts: f64) {
        let ts_us = ts * 1e6;
        if let Some(f) = self.flows.get_mut(&key) {
            f.add(ts_us, size as f64, true, flags);
        } else if let Some(f) = self.flows.get_mut(&key.reversed()) {
            f.add(ts_us, size as f64, false, flags);
        } else if self.flows.len() >= self.max_flows {
            self.rejected += 1;
        } else {
            let mut f = Flow::new(key, ts_us);
            f.add(ts_us, size as f64, true, flags);
            self.flows.insert(key, f);
        }
    }

    pub fn expire(&mut self, now: f64) -> Vec<Flow> {
        let now_us = now * 1e6;
        let (idle, max_active) = (self.idle * 1e6, self.max_active * 1e6);
        let done: Vec<Key> = self
            .flows
            .iter()
            .filter(|(_, f)| f.closed || now_us - f.last > idle || now_us - f.start > max_active)
            .map(|(k, _)| *k)
            .collect();
        done.into_iter().filter_map(|k| self.flows.remove(&k)).collect()
    }
}
