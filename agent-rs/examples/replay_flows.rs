//! Replay RECORDED flows (recorder format 2) through the scan rules and print every detection: `ip,rule,time,reason`.
//!
//!     python -c "..." prepares data/vps/flows_v2.csv (columns ts_ms,src,dst,sport,dport,proto,fwd,bwd in time order), then
//!     cargo run --release --example replay_flows -- data/vps/flows_v2.csv > scan_detections.csv
//!
//! The flows' own timestamps drive the window, so ten hours replay in seconds. Addresses the live agent never acts on (private ranges, resolvers,
//! this machine) are skipped exactly as the sensor loop skips them; REPLAY_OWN names this machine's public address (default 152.67.7.144).

use std::{env, fs, io::Write};

use cloudily_agent::{
    allowlist::Allowlist,
    flowmeter::Key,
    logwatch::L7Config,
    scan::ScanTracker,
};

fn ip(s: &str) -> Option<[u8; 4]> {
    let o: Vec<u8> = s.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u8>>>()?;
    (o.len() == 4).then(|| [o[0], o[1], o[2], o[3]])
}

fn main() {
    let path = env::args().nth(1).expect("usage: replay_flows <flows_v2.csv>");
    let mut allow = Allowlist::default();
    allow.set_extra(&[env::var("REPLAY_OWN").unwrap_or_else(|_| "152.67.7.144".into())]);
    let cfg = L7Config::default();
    let mut tracker = ScanTracker::new();
    let out = std::io::stdout();
    let mut out = out.lock();
    let (mut seen, mut skipped) = (0u64, 0u64);
    for line in fs::read_to_string(&path).expect("read").lines().skip(1) {
        let f: Vec<&str> = line.split(',').collect();
        if f.len() < 8 {
            continue;
        }
        let (Some(src), Some(dst)) = (ip(f[1]), ip(f[2])) else { continue };
        if allow.contains(src) {
            skipped += 1;
            continue;
        }
        let key = Key { src, dst, sport: f[3].parse().unwrap_or(0), dport: f[4].parse().unwrap_or(0), proto: f[5].parse().unwrap_or(0) };
        let mut feats = [0.0f64; 45];
        feats[1] = f[6].parse().unwrap_or(0.0);
        feats[2] = f[7].parse().unwrap_or(0.0);
        let t = f[0].parse::<f64>().unwrap_or(0.0) / 1000.0;
        seen += 1;
        if let Some(d) = tracker.observe(&cfg, &key, &feats, t) {
            writeln!(out, "{}.{}.{}.{},{},{},{}", src[0], src[1], src[2], src[3], d.rule, t as u64, d.reason).unwrap();
        }
    }
    eprintln!("replayed {seen} flows ({skipped} from addresses the agent never acts on)");
}
