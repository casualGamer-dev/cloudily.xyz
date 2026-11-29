//! cloudily.xyz agent (Rust).
//!   cloudily-agent enroll --token <token> [--backend URL] [--name NAME]   once: get this node's wallet and API key from the dashboard token
//!   cloudily-agent run                                                      the agent (outbound-only: opens no listening port)
//!   cloudily-agent version
//!   cloudily-agent sniff [--iface IF] [--models DIR] [--secs N] [--dump F.csv]   live capture -> batched scoring -> per-second stats; --dump writes every flow (format 2: time, source, destination, ports, protocol, direction, score, 45 features)
//!   cloudily-agent firewall hold <ip> <secs> [--backend nftables|iptables]  block an address for N seconds, then unblock it
//!   cloudily-agent verify-update <staged> <manifest> <sig>               exit 0 only if the staged file is a validly signed, newer build (used by the root update step)
//!   cloudily-agent firewall reconcile                                       remove what a crashed run left in our nftables set
//! Environment: CLOUDBOOT_HOME, CLOUDBOOT_MODELS, CLOUDILY_BACKEND, CLOUDILY_TOKEN, NODE_NAME, SENSOR (capture | replay | off), CAPTURE_IFACE,
//! LEARN_COOLDOWN_SEC (default 21600), POLL_SEC, CONFIG_SEC, TELEMETRY_SEC, PUBLISH_DELAY_SEC, PUBLISH_RETRY_SEC, HEURISTIC_PKT_COUNT, CAPTURE_MAX_FLOWS, CAPTURE_MAX_PENDING.

use cloudily_agent::agent::{self, home_dir, models_dir, Agent, Env};

type AnyErr = Box<dyn std::error::Error + Send + Sync>;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| std::env::var("COMPUTERNAME").ok()).unwrap_or_else(|| "node".into())
}

fn backend_url(args: &[String]) -> String {
    arg(args, "--backend").or_else(|| std::env::var("CLOUDILY_BACKEND").ok()).unwrap_or_else(|| "https://api.cloudily.xyz".into())
}

fn run() -> Result<(), AnyErr> {
    if cloudily_agent::updater::TEST_CRASH {
        eprintln!("cloudily-agent: built with CLOUDILY_TEST_CRASH, exiting (this exists only to test the update rollback)");
        std::process::exit(3);
    }
    let home = home_dir();
    if !home.join("agent.json").exists() {
        if let Ok(token) = std::env::var("CLOUDILY_TOKEN") {
            // container / installer path: one token, nothing else
            agent::enroll(&backend_url(&[]), &token, &std::env::var("NODE_NAME").unwrap_or_else(|_| hostname()), &home)?;
        }
    }
    Agent::new(&home, models_dir().as_deref(), Env::from_env())?.run();
    Ok(())
}

#[cfg(target_os = "linux")]
fn sniff(args: &[String]) -> Result<(), AnyErr> {
    use cloudily_agent::{detector::Detector, sensor};
    use std::{
        io::Write,
        path::PathBuf,
        time::{Duration, Instant},
    };

    let secs: u64 = arg(args, "--secs").and_then(|s| s.parse().ok()).unwrap_or(10);
    let det = match arg(args, "--models").map(PathBuf::from).or_else(models_dir) {
        Some(m) => Detector::load(&m.join("cloudboot.bin"), &m.join("cloudboot_meta.json"))?,
        None => Detector::embedded()?,
    };
    let mut dump = match arg(args, "--dump") {
        Some(p) => {
            let mut w = std::io::BufWriter::new(std::fs::File::create(p)?);
            // format 2 (columns, no comment line, so any CSV reader takes it): time of the flow's first packet, its key, direction, the model score, the 45 features
            writeln!(w, "ts_ms,src,dst,sport,dport,proto,dir,score,{}", cloudily_agent::flowmeter::FEATURE_NAMES.join(","))?;
            Some(w)
        }
        None => None,
    };
    let own = cloudily_agent::allowlist::Allowlist::local_addresses();
    let cap = sensor::Capture::start(sensor::Options { iface: arg(args, "--iface"), ..Default::default() })?;
    println!("capturing for {secs}s (threshold {})", det.threshold);
    println!("{:>4} {:>9} {:>9} {:>8} {:>10} {:>8} {:>9} {:>8}", "sec", "pkts/s", "scored/s", "flagged", "kern_drop", "dropped", "rejected", "pending");
    let (start, mut last, mut prev) = (Instant::now(), Instant::now(), cap.stats());
    let (mut scored, mut flagged, mut s0, mut f0) = (0u64, 0u64, 0u64, 0u64);
    while start.elapsed() < Duration::from_secs(secs) {
        let batch = cap.drain(256);
        if batch.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
        } else {
            let raw: Vec<f32> = batch.iter().flat_map(|r| r.features.iter().map(|&x| x as f32)).collect();
            let scores = det.score(&raw); // one forward pass for the whole batch
            scored += scores.len() as u64;
            flagged += scores.iter().filter(|&&s| s > det.threshold).count() as u64;
            if let Some(w) = dump.as_mut() {
                for (r, sc) in batch.iter().zip(&scores) {
                    let (s, d, k) = (r.key.src, r.key.dst, &r.key);
                    let dir = if own.contains(&s) { "out" } else { "in" }; // our own address as the source: traffic this machine started
                    write!(w, "{},{}.{}.{}.{},{}.{}.{}.{},{},{},{},{dir},{sc}", (r.start_us / 1000.0) as u64, s[0], s[1], s[2], s[3], d[0], d[1], d[2], d[3], k.sport, k.dport, k.proto)?;
                    for x in r.features.iter() {
                        write!(w, ",{x}")?;
                    }
                    writeln!(w)?;
                }
            }
        }
        if last.elapsed() >= Duration::from_secs(1) {
            let st = cap.stats();
            println!(
                "{:>4} {:>9} {:>9} {:>8} {:>10} {:>8} {:>9} {:>8}",
                start.elapsed().as_secs(),
                st.packets - prev.packets,
                scored - s0,
                flagged - f0,
                st.kernel_drops,
                st.flows_dropped,
                st.flows_rejected,
                st.pending_flows
            );
            (last, prev, s0, f0) = (Instant::now(), st, scored, flagged);
        }
    }
    if let Some(w) = dump.as_mut() {
        w.flush()?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn firewall(args: &[String]) -> Result<(), AnyErr> {
    use cloudily_agent::defense::{detect_backend, Backend, Context, Defense, SystemRunner};
    use std::{thread, time::Duration};

    if args.first().map(String::as_str) == Some("reconcile") {
        // what a restarted agent does with leftovers, as a command: adopt what is in our nftables set, then remove it
        let mut d = Defense::new(true, detect_backend(&mut SystemRunner::new()), Box::new(SystemRunner::new()), None);
        let adopted = d.adopt_existing();
        println!("adopted {} address(es) left in the kernel: {adopted:?}", adopted.len());
        println!("removed {}", d.clear_all_rules());
        return Ok(());
    }
    if args.first().map(String::as_str) != Some("hold") || args.len() < 3 {
        return Err("usage: firewall hold <ip> <secs> [--backend nftables|iptables] | firewall reconcile".into());
    }
    let secs: u64 = args[2].parse()?;
    let backend = match arg(args, "--backend").as_deref() {
        Some("nftables") => Backend::Nftables,
        Some("iptables") => Backend::Iptables,
        Some(other) => return Err(format!("unknown backend {other}").into()),
        None => detect_backend(&mut SystemRunner::new()),
    };
    let mut d = Defense::new(true, backend, Box::new(SystemRunner::new()), None);
    let ctx = Context { attack_type: "manual".into(), score: 1.0, agent_id: "cli".into() };
    println!("backend {backend:?}: blocked {:?}", d.apply_threat_indicators(&[args[1].as_str()], &ctx));
    thread::sleep(Duration::from_secs(secs));
    println!("unblocked: {}", d.revoke_rule(&args[1]));
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<(), AnyErr> = match args.first().map(String::as_str) {
        Some("enroll") => match arg(&args, "--token") {
            Some(t) => agent::enroll(&backend_url(&args), &t, &arg(&args, "--name").unwrap_or_else(hostname), &home_dir()).map(|_| ()),
            None => Err("usage: enroll --token <token> [--backend URL] [--name NAME]".into()),
        },
        Some("run") => run(),
        Some("version") | Some("--version") | Some("-V") => {
            println!("cloudily-agent {} ({})", cloudily_agent::updater::VERSION, std::env::consts::ARCH);
            Ok(())
        }
        Some("verify-update") => match args.get(1..4) {
            Some([staged, manifest, sig]) => match cloudily_agent::updater::verify_update_files(std::path::Path::new(staged), std::path::Path::new(manifest), std::path::Path::new(sig), cloudily_agent::updater::VERSION) {
                Ok(v) => {
                    println!("{v}");
                    Ok(())
                }
                Err(e) => Err(e.into()),
            },
            _ => Err("usage: verify-update <staged> <manifest> <signature>".into()),
        },
        #[cfg(target_os = "linux")]
        Some("sniff") => sniff(&args[1..]),
        #[cfg(target_os = "linux")]
        Some("firewall") => firewall(&args[1..]),
        _ => {
            println!("cloudily-agent {} (Rust). Commands: enroll, run, sniff, firewall, verify-update. See the header of src/main.rs.", cloudily_agent::updater::VERSION);
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("cloudily-agent: {e}");
        std::process::exit(1);
    }
}
