//! Live capture on a real Linux kernel (needs root / CAP_NET_RAW; skipped otherwise). Loopback datagrams must become one-packet flows.
#![cfg(target_os = "linux")]

use std::{net::UdpSocket, thread, time::Duration};

use cloudily_agent::sensor::{Capture, Options};

#[test]
fn loopback_datagrams_become_single_packet_flows() {
    let cap = match Capture::start(Options { idle_secs: 0.5, ..Default::default() }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("skipped: cannot open a raw packet socket ({e}); run as root");
            return;
        }
    };
    thread::sleep(Duration::from_millis(500));
    let rx = UdpSocket::bind("127.0.0.1:9999").unwrap();
    for _ in 0..30 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap(); // a new source port per datagram = a new flow
        s.send_to(&[7u8; 50], "127.0.0.1:9999").unwrap();
    }
    thread::sleep(Duration::from_millis(3000));
    let flows: Vec<_> = cap.drain(1000).into_iter().filter(|r| r.key.src == [127, 0, 0, 1]).collect();
    drop(rx);
    let st = cap.stats();
    assert!(flows.len() >= 30, "expected 30 flows, got {} ({st:?})", flows.len());
    // feature 1 = Total Fwd Packets, 3 = Fwd Packets Length Total: the duplicate loopback copy must not be counted
    assert!(flows.iter().filter(|r| r.features[1] == 1.0 && r.features[3] == 50.0).count() >= 30, "duplicates counted: {st:?}");
    assert_eq!((st.kernel_drops, st.flows_dropped), (0, 0));
}
