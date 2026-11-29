//! Test load generator (not part of the agent): UDP flows from local addresses 203.0.113.{1,11..17} to 203.0.113.9 (all added to `lo` by the test),
//! 4 packets per flow, a new source port per flow, paced across several threads so one generator can outrun the agent.
//! Flows rotate over 8 source addresses: one address has only ~28,000 ephemeral ports, and a reused port merges into a flow that is still being
//! tracked, which caps the number of DISTINCT flows per second at a few thousand whatever the agent can do.
//!   loadgen <flows_per_sec> <seconds> [threads]

use std::{
    net::UdpSocket,
    thread,
    time::{Duration, Instant},
};

const SOURCES: [u8; 8] = [1, 11, 12, 13, 14, 15, 16, 17];

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let fps: f64 = a.get(1).and_then(|s| s.parse().ok()).expect("usage: loadgen <flows_per_sec> <seconds> [threads]");
    let secs: f64 = a.get(2).and_then(|s| s.parse().ok()).expect("usage: loadgen <flows_per_sec> <seconds> [threads]");
    let threads: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(((fps / 2500.0).ceil() as usize).max(1));
    let start = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            thread::spawn(move || {
                let per = fps / threads as f64;
                let (mut sent, payload) = (0u64, [7u8; 64]);
                while start.elapsed().as_secs_f64() < secs {
                    let src = SOURCES[(sent as usize + t) % SOURCES.len()];
                    if let Ok(s) = UdpSocket::bind(format!("203.0.113.{src}:0")) {
                        for _ in 0..4 {
                            let _ = s.send_to(&payload, "203.0.113.9:9");
                        }
                        sent += 1;
                    }
                    let ahead = sent as f64 / per - start.elapsed().as_secs_f64();
                    if ahead > 0.0005 {
                        thread::sleep(Duration::from_secs_f64(ahead));
                    }
                }
                sent
            })
        })
        .collect();
    let sent: u64 = handles.into_iter().map(|h| h.join().unwrap_or(0)).sum();
    let t = start.elapsed().as_secs_f64();
    println!("sent {sent} flows ({} pkts) in {t:.1}s = {:.0} flows/s", sent * 4, sent as f64 / t);
}
