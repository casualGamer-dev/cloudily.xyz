//! Local firewall enforcement for Linux (port of threatshare/defense.py): block and unblock source addresses.
//!
//! nftables: ONE table `cloudily` with ONE interval set `blocklist` and one drop rule that matches it. Adding N addresses is a single
//! `nft -f -` transaction and lookup stays O(1). iptables fallback: one `iptables-restore --noflush` call per batch. Dry-run (the default)
//! runs nothing and only tracks what it would have blocked. Commands go through a `Runner`, so tests check the exact commands.
//! Windows (netsh) and macOS (pf) are not ported: the fleet is Linux servers.

use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const NFT_TABLE: &str = "cloudily";
pub const NFT_SET: &str = "blocklist";

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command. `SystemRunner` spawns processes; tests substitute a fake.
pub trait Runner: Send {
    fn run(&mut self, cmd: &[&str], stdin: Option<&str>) -> io::Result<Out>;
}

/// Spawns the process, prefixing `sudo` unless we are root (containers and root services have no sudo) or `CLOUDILY_NO_SUDO` is set: the packaged
/// systemd service runs as an unprivileged user that holds CAP_NET_ADMIN and CAP_NET_RAW, and child processes such as `nft` inherit those capabilities.
pub struct SystemRunner {
    sudo: bool,
}

impl SystemRunner {
    pub fn new() -> SystemRunner {
        #[cfg(target_os = "linux")]
        let sudo = unsafe { libc::geteuid() } != 0 && std::env::var_os("CLOUDILY_NO_SUDO").is_none();
        #[cfg(not(target_os = "linux"))]
        let sudo = true;
        SystemRunner { sudo }
    }
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl Runner for SystemRunner {
    fn run(&mut self, cmd: &[&str], stdin: Option<&str>) -> io::Result<Out> {
        let mut argv: Vec<&str> = if self.sudo { vec!["sudo"] } else { vec![] };
        argv.extend_from_slice(cmd);
        let mut child = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes())?;
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        let o = rx.recv_timeout(Duration::from_secs(30)).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "firewall command timed out"))??;
        Ok(Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
    None,
}

/// nftables if `nft` works, else iptables if it is installed.
pub fn detect_backend(r: &mut dyn Runner) -> Backend {
    // an administrator can force one (CLOUDILY_FIREWALL=iptables|nftables), e.g. on a host where both exist but only one is in use
    if std::env::var("CLOUDILY_FIREWALL").as_deref() == Ok("iptables") && r.run(&["iptables", "--version"], None).map_or(false, |o| o.code == 0) {
        return Backend::Iptables;
    }
    if r.run(&["nft", "list", "tables"], None).map_or(false, |o| o.code == 0) {
        Backend::Nftables
    } else if r.run(&["iptables", "--version"], None).map_or(false, |o| o.code == 0) {
        Backend::Iptables
    } else {
        Backend::None
    }
}

pub const NFT_RL_CHAIN: &str = "ratelimit";
pub const IPT_RL_CHAIN: &str = "CLOUDILY_RL";

/// What a rate-limit rule limits, per source address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateKind {
    /// TCP SYN packets per second (SYN floods).
    Syn,
    /// New connections per second, any protocol (or one TCP port).
    New,
    /// UDP packets per second.
    Udp,
    /// ICMP packets per second.
    Icmp,
    /// Concurrent connections per source (a ceiling, not a rate).
    Conn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateSpec {
    pub id: String,
    pub kind: RateKind,
    pub port: Option<u16>,
    pub rate: u64,
    pub burst: u64,
    pub max: u64,
}

fn ident(id: &str) -> String {
    id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(24).collect()
}

/// One nft transaction: our table, the `ratelimit` chain emptied and refilled. Loopback and allowlisted sources are never limited.
pub fn nft_ratelimit_script(specs: &[RateSpec], allow: &[String]) -> String {
    let mut s = format!(
        "add table ip {NFT_TABLE}\nadd chain ip {NFT_TABLE} {NFT_RL_CHAIN} {{ type filter hook input priority -20; policy accept; }}\nflush chain ip {NFT_TABLE} {NFT_RL_CHAIN}\n\
         add rule ip {NFT_TABLE} {NFT_RL_CHAIN} iifname \"lo\" accept\n"
    );
    if !allow.is_empty() {
        s += &format!("add rule ip {NFT_TABLE} {NFT_RL_CHAIN} ip saddr {{ {} }} accept\n", allow.join(", "));
    }
    for r in specs {
        let port = |proto: &str| r.port.map(|p| format!("{proto} dport {p} ")).unwrap_or_default();
        let name = ident(&r.id);
        let (m, tail) = match r.kind {
            RateKind::Syn => (format!("{}tcp flags & (syn | ack) == syn", port("tcp")), format!("meter rl_{name} {{ ip saddr limit rate over {}/second burst {} packets }}", r.rate, r.burst)),
            RateKind::New => (format!("{}ct state new", r.port.map(|p| format!("tcp dport {p} ")).unwrap_or_default()), format!("meter rl_{name} {{ ip saddr limit rate over {}/second burst {} packets }}", r.rate, r.burst)),
            RateKind::Udp => (if r.port.is_some() { port("udp").trim_end().to_string() } else { "meta l4proto udp".into() }, format!("meter rl_{name} {{ ip saddr limit rate over {}/second burst {} packets }}", r.rate, r.burst)),
            RateKind::Icmp => ("meta l4proto icmp".to_string(), format!("meter rl_{name} {{ ip saddr limit rate over {}/second burst {} packets }}", r.rate, r.burst)),
            RateKind::Conn => (format!("{}ct state new", r.port.map(|p| format!("tcp dport {p} ")).unwrap_or_default()), format!("meter rl_{name} {{ ip saddr ct count over {} }}", r.max)),
        };
        s += &format!("add rule ip {NFT_TABLE} {NFT_RL_CHAIN} {m} {tail} counter drop comment \"cloudily:{name}\"\n");
    }
    s
}

/// iptables fallback: `iptables-restore --noflush` input that empties and refills our `CLOUDILY_RL` chain (the jump from INPUT is added separately).
pub fn iptables_ratelimit_script(specs: &[RateSpec], allow: &[String]) -> String {
    let mut s = format!("*filter\n:{IPT_RL_CHAIN} - [0:0]\n-A {IPT_RL_CHAIN} -i lo -j RETURN\n");
    for a in allow {
        s += &format!("-A {IPT_RL_CHAIN} -s {a} -j RETURN\n");
    }
    for r in specs {
        let name = ident(&r.id);
        let dport = r.port.map(|p| format!(" --dport {p}")).unwrap_or_default();
        let hl = format!("-m hashlimit --hashlimit-above {}/second --hashlimit-burst {} --hashlimit-mode srcip --hashlimit-name rl_{name}", r.rate, r.burst);
        let rule = match r.kind {
            RateKind::Syn => format!("-p tcp --syn{dport} {hl}"),
            RateKind::New => format!("{} -m conntrack --ctstate NEW {hl}", if r.port.is_some() { format!("-p tcp{dport}") } else { String::new() }),
            RateKind::Udp => format!("-p udp{dport} {hl}"),
            RateKind::Icmp => format!("-p icmp {hl}"),
            RateKind::Conn => format!("-p tcp --syn{dport} -m connlimit --connlimit-above {} --connlimit-mask 32", r.max),
        };
        s += &format!("-A {IPT_RL_CHAIN} {} -m comment --comment cloudily:{name} -j DROP\n", rule.trim());
    }
    s + "COMMIT\n"
}

/// What the dashboard / detector knew when the block was requested.
#[derive(Clone, Debug)]
pub struct Context {
    pub attack_type: String,
    pub score: f32,
    pub agent_id: String,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub created: String,
    /// None in dry-run.
    pub rule_id: Option<String>,
    pub context: Context,
}

pub struct Defense {
    /// false = dry-run: track and log, run nothing.
    pub enable_firewall: bool,
    pub backend: Backend,
    pub active: HashMap<String, Rule>,
    runner: Box<dyn Runner + Send>,
    nft_ready: bool,
    mitigations_log: Option<PathBuf>,
    /// Rate-limit rules currently installed (or, in dry-run, that would be).
    pub ratelimits: usize,
}

/// `a.b.c.d` or `a.b.c.d/nn` with octets up to 255 (the prefix is checked by the firewall itself).
pub fn is_valid_indicator(s: &str) -> bool {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (s, None),
    };
    let octets: Vec<&str> = ip.split('.').collect();
    let digits = |x: &str, max_len: usize| !x.is_empty() && x.len() <= max_len && x.bytes().all(|b| b.is_ascii_digit());
    octets.len() == 4 && octets.iter().all(|o| digits(o, 3) && o.parse::<u16>().map_or(false, |v| v <= 255)) && prefix.map_or(true, |p| digits(p, 2))
}

/// Seconds since the epoch as `2026-11-22T20:01:39.123456+00:00` (what Python's isoformat() writes).
pub fn iso8601_utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (days, rem) = ((d.as_secs() / 86_400) as i64, d.as_secs() % 86_400);
    // civil-from-days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as i64;
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}+00:00", rem / 3600, rem % 3600 / 60, rem % 60, d.subsec_micros())
}

impl Defense {
    pub fn new(enable_firewall: bool, backend: Backend, runner: Box<dyn Runner + Send>, mitigations_log: Option<PathBuf>) -> Defense {
        Defense { enable_firewall, backend, active: HashMap::new(), runner, nft_ready: false, mitigations_log, ratelimits: 0 }
    }

    /// The real thing: detects nftables / iptables and spawns processes (needs root or passwordless sudo once enforcing).
    pub fn system(enable_firewall: bool, mitigations_log: Option<PathBuf>) -> Defense {
        let mut r = SystemRunner::new();
        let backend = detect_backend(&mut r);
        Defense::new(enable_firewall, backend, Box::new(r), mitigations_log)
    }

    fn run(&mut self, cmd: &[&str], stdin: Option<&str>) -> io::Result<Out> {
        self.runner.run(cmd, stdin)
    }

    /// Create our table, set and drop rule if they are not there yet (idempotent; safe on a machine with no ruleset).
    fn nft_setup(&mut self) -> bool {
        if self.nft_ready {
            return true;
        }
        let setup = format!(
            "add table ip {NFT_TABLE}\nadd set ip {NFT_TABLE} {NFT_SET} {{ type ipv4_addr; flags interval; }}\n\
             add chain ip {NFT_TABLE} input {{ type filter hook input priority -10; policy accept; }}\n"
        );
        if !matches!(self.run(&["nft", "-f", "-"], Some(&setup)), Ok(o) if o.code == 0) {
            return false;
        }
        let listing = self.run(&["nft", "list", "chain", "ip", NFT_TABLE, "input"], None).map(|o| o.stdout).unwrap_or_default();
        if !listing.contains(&format!("@{NFT_SET}")) {
            let at = format!("@{NFT_SET}");
            if !matches!(self.run(&["nft", "add", "rule", "ip", NFT_TABLE, "input", "ip", "saddr", &at, "drop"], None), Ok(o) if o.code == 0) {
                return false;
            }
        }
        self.nft_ready = true;
        true
    }

    /// Add all addresses in ONE nft transaction; a rejected batch is retried one by one so a bad element cannot block the rest.
    fn nft_add(&mut self, ips: &[String]) -> HashMap<String, String> {
        let mut out = HashMap::new();
        if !self.nft_setup() {
            eprintln!("could not set up the nftables blocklist");
            return out;
        }
        let script = format!("add element ip {NFT_TABLE} {NFT_SET} {{ {} }}\n", ips.join(", "));
        match self.run(&["nft", "-f", "-"], Some(&script)) {
            Ok(o) if o.code == 0 => ips.iter().for_each(|ip| {
                out.insert(ip.clone(), format!("nftables_set_{ip}"));
            }),
            Ok(o) if ips.len() > 1 => {
                eprintln!("nftables batch rejected ({}); retrying one by one", o.stderr.trim().chars().take(80).collect::<String>());
                for ip in ips {
                    out.extend(self.nft_add(std::slice::from_ref(ip)));
                }
            }
            Ok(o) => eprintln!("nftables returned code {}: {}", o.code, o.stderr.chars().take(100).collect::<String>()),
            Err(e) => eprintln!("nftables error: {e}"),
        }
        out
    }

    /// iptables fallback: one `iptables-restore --noflush` inserts every rule atomically.
    fn iptables_add(&mut self, ips: &[String]) -> HashMap<String, String> {
        let script: String = "*filter\n".to_string() + &ips.iter().map(|ip| format!("-I INPUT -s {ip} -j DROP\n")).collect::<String>() + "COMMIT\n";
        match self.run(&["iptables-restore", "--noflush"], Some(&script)) {
            Ok(o) if o.code == 0 => ips.iter().map(|ip| (ip.clone(), format!("iptables_drop_{ip}"))).collect(),
            Ok(o) => {
                eprintln!("iptables-restore returned code {}: {}", o.code, o.stderr.chars().take(100).collect::<String>());
                HashMap::new()
            }
            Err(e) => {
                eprintln!("iptables error: {e}");
                HashMap::new()
            }
        }
    }

    /// Block these sources. Returns the ones newly blocked. Duplicates, invalid indicators and already-active ones are skipped.
    pub fn apply_threat_indicators(&mut self, indicators: &[&str], ctx: &Context) -> Vec<String> {
        let mut new: Vec<String> = Vec::new();
        for ind in indicators.iter().map(|i| i.trim()) {
            if !is_valid_indicator(ind) {
                eprintln!("Invalid IP/CIDR indicator: {ind}");
            } else if !self.active.contains_key(ind) && !new.iter().any(|n| n == ind) {
                new.push(ind.to_string());
            }
        }
        if new.is_empty() {
            return new;
        }
        let ids: HashMap<String, String> = if !self.enable_firewall {
            HashMap::new()
        } else {
            match self.backend {
                Backend::Nftables => self.nft_add(&new),
                Backend::Iptables => self.iptables_add(&new),
                Backend::None => {
                    eprintln!("No Linux firewall backend available");
                    HashMap::new()
                }
            }
        };
        let mut applied = Vec::new();
        for ind in new {
            let rule_id = ids.get(&ind).cloned();
            if self.enable_firewall && rule_id.is_none() {
                eprintln!("Failed to create firewall rule for {ind}");
                continue;
            }
            self.log_mitigation(&ind, ctx, &rule_id);
            self.active.insert(ind.clone(), Rule { created: iso8601_utc(SystemTime::now()), rule_id, context: ctx.clone() });
            applied.push(ind);
        }
        applied
    }

    /// Addresses a previous run left in OUR nftables set (after a crash or a kill): the agent keeps its block list in memory, so without this they
    /// would stay blocked forever. The set belongs to our own table, so every entry is ours to adopt; they are tracked like any other block (the caller
    /// gives them a fresh TTL). iptables rules are never adopted: they cannot be told apart from the administrator's own.
    pub fn adopt_existing(&mut self) -> Vec<String> {
        if self.backend != Backend::Nftables {
            return vec![];
        }
        let Ok(out) = self.run(&["nft", "list", "set", "ip", NFT_TABLE, NFT_SET], None) else { return vec![] };
        if out.code != 0 {
            return vec![]; // no such table yet: a clean machine
        }
        let after = out.stdout.split_once("elements = {").map_or("", |(_, rest)| rest.split('}').next().unwrap_or(""));
        let ctx = Context { attack_type: "adopted".into(), score: 0.0, agent_id: "reconcile".into() };
        let mut adopted = Vec::new();
        for ip in after.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            if is_valid_indicator(ip) && !self.active.contains_key(ip) {
                self.active.insert(ip.to_string(), Rule { created: iso8601_utc(SystemTime::now()), rule_id: Some(format!("nftables_set_{ip}")), context: ctx.clone() });
                adopted.push(ip.to_string());
            }
        }
        adopted
    }

    /// Remove a rule. A rule that is already gone from the firewall counts as removed.
    pub fn revoke_rule(&mut self, indicator: &str) -> bool {
        let Some(rule) = self.active.get(indicator) else {
            eprintln!("No active rule found for {indicator}");
            return false;
        };
        let rule_id = match &rule.rule_id {
            Some(id) => id.clone(), // it exists in the kernel (even if enforcement was switched off since): remove it there too
            None => {
                self.active.remove(indicator); // dry-run: nothing was ever applied
                return true;
            }
        };
        let element = format!("{{ {} }}", rule_id.strip_prefix("nftables_set_").unwrap_or(""));
        let result = if let Some(ip) = rule_id.strip_prefix("iptables_drop_") {
            self.run(&["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], None)
        } else if rule_id.starts_with("nftables_set_") {
            self.run(&["nft", "delete", "element", "ip", NFT_TABLE, NFT_SET, &element], None)
        } else {
            eprintln!("Unknown rule format: {rule_id}");
            return false;
        };
        match result {
            Ok(o) if o.code == 0 || o.stderr.contains("No such file or directory") || o.stderr.contains("does not exist") => {
                self.active.remove(indicator);
                true
            }
            Ok(o) => {
                eprintln!("Failed to revoke rule: {}", o.stderr.chars().take(100).collect::<String>());
                false
            }
            Err(e) => {
                eprintln!("Error revoking rule: {e}");
                false
            }
        }
    }

    /// Replace ALL rate-limit rules with these (one transaction: no moment without protection, none half-applied). Loopback and `allow` are exempt.
    /// Returns false if the firewall refused them. Dry-run only counts.
    pub fn set_ratelimits(&mut self, specs: &[RateSpec], allow: &[String]) -> bool {
        if !self.enable_firewall {
            self.ratelimits = specs.len();
            return true;
        }
        let ok = match self.backend {
            Backend::Nftables => {
                let script = nft_ratelimit_script(specs, allow);
                matches!(self.run(&["nft", "-f", "-"], Some(&script)), Ok(o) if o.code == 0)
            }
            Backend::Iptables => {
                let jump = ["iptables", "-C", "INPUT", "-j", IPT_RL_CHAIN];
                if !matches!(self.run(&jump, None), Ok(o) if o.code == 0) {
                    // the chain must exist before it can be jumped to
                    let _ = self.run(&["iptables-restore", "--noflush"], Some(&format!("*filter\n:{IPT_RL_CHAIN} - [0:0]\nCOMMIT\n")));
                    let _ = self.run(&["iptables", "-I", "INPUT", "1", "-j", IPT_RL_CHAIN], None);
                }
                let script = iptables_ratelimit_script(specs, allow);
                matches!(self.run(&["iptables-restore", "--noflush"], Some(&script)), Ok(o) if o.code == 0)
            }
            Backend::None => false,
        };
        if ok {
            self.ratelimits = specs.len();
        }
        ok
    }

    /// Remove every rate-limit rule (kill switch, shutdown). A chain that was never created counts as cleared.
    pub fn clear_ratelimits(&mut self) -> bool {
        if self.ratelimits == 0 && !self.enable_firewall {
            return true;
        }
        let ok = match self.backend {
            Backend::Nftables => {
                let _ = self.run(&["nft", "flush", "chain", "ip", NFT_TABLE, NFT_RL_CHAIN], None);
                true
            }
            Backend::Iptables => {
                let _ = self.run(&["iptables", "-F", IPT_RL_CHAIN], None);
                true
            }
            Backend::None => false,
        };
        self.ratelimits = 0;
        ok
    }

    /// Remove every rule we added. The nftables set is flushed in one call instead of one call per address.
    pub fn clear_all_rules(&mut self) -> usize {
        let mut count = 0;
        if self.enable_firewall && self.backend == Backend::Nftables && matches!(self.run(&["nft", "flush", "set", "ip", NFT_TABLE, NFT_SET], None), Ok(o) if o.code == 0) {
            let gone: Vec<String> = self.active.iter().filter(|(_, r)| r.rule_id.as_deref().map_or(false, |i| i.starts_with("nftables_set_"))).map(|(k, _)| k.clone()).collect();
            count += gone.len();
            gone.iter().for_each(|k| {
                self.active.remove(k);
            });
        }
        for ind in self.active.keys().cloned().collect::<Vec<_>>() {
            if self.revoke_rule(&ind) {
                count += 1;
            }
        }
        eprintln!("Cleared {count} firewall rules");
        count
    }

    fn log_mitigation(&self, ind: &str, ctx: &Context, rule_id: &Option<String>) {
        let Some(path) = &self.mitigations_log else { return };
        let line = format!(
            "{} {} BLOCK {ind} attack_type={} score={:.3} rule_id={}\n",
            iso8601_utc(SystemTime::now()),
            ctx.agent_id,
            ctx.attack_type,
            ctx.score,
            rule_id.as_deref().unwrap_or("None")
        );
        if let Err(e) = OpenOptions::new().create(true).append(true).open(path).and_then(|mut f| f.write_all(line.as_bytes())) {
            eprintln!("Failed to log mitigation: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    type Call = (Vec<String>, Option<String>);
    type Responder = Box<dyn Fn(&[&str], Option<&str>) -> Out + Send>;

    struct Fake {
        calls: Arc<Mutex<Vec<Call>>>,
        respond: Responder,
    }

    impl Runner for Fake {
        fn run(&mut self, cmd: &[&str], stdin: Option<&str>) -> io::Result<Out> {
            self.calls.lock().unwrap().push((cmd.iter().map(|s| s.to_string()).collect(), stdin.map(String::from)));
            Ok((self.respond)(cmd, stdin))
        }
    }

    fn ok(stdout: &str) -> Out {
        Out { code: 0, stdout: stdout.into(), stderr: String::new() }
    }

    fn make(backend: Backend, respond: Responder) -> (Defense, Arc<Mutex<Vec<Call>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (Defense::new(true, backend, Box::new(Fake { calls: calls.clone(), respond }), None), calls)
    }

    fn ctx() -> Context {
        Context { attack_type: "ddos".into(), score: 0.9, agent_id: "t".into() }
    }

    fn stdins(calls: &Arc<Mutex<Vec<Call>>>) -> Vec<String> {
        calls.lock().unwrap().iter().filter_map(|c| c.1.clone()).collect()
    }

    #[test]
    fn nft_batch_is_one_transaction_for_all_addresses() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok("chain input { ip saddr @blocklist drop }")));
        let ips: Vec<String> = (1..=200).map(|i| format!("198.18.0.{i}")).collect();
        let mut asked: Vec<&str> = ips.iter().map(String::as_str).collect();
        asked.extend(ips[..50].iter().map(String::as_str)); // duplicates
        asked.extend(["not-an-ip", "1.2.3.999"]); // junk
        let applied = d.apply_threat_indicators(&asked, &ctx());
        assert_eq!(applied.len(), 200);
        let adds: Vec<String> = stdins(&calls).into_iter().filter(|s| s.starts_with("add element")).collect();
        assert_eq!(adds.len(), 1);
        assert!(ips.iter().all(|ip| adds[0].contains(ip.as_str())) && adds[0].matches(',').count() == 199);
        assert_eq!(d.active["198.18.0.1"].rule_id.as_deref(), Some("nftables_set_198.18.0.1"));
        let n = calls.lock().unwrap().len();
        d.apply_threat_indicators(&["198.18.0.1", "198.18.0.2"], &ctx()); // already active: nothing is run
        assert_eq!(calls.lock().unwrap().len(), n);
    }

    #[test]
    fn nft_setup_happens_once_and_creates_set_and_hook() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok(""))); // empty chain listing: the drop rule must be added
        d.apply_threat_indicators(&["198.18.0.1"], &ctx());
        d.apply_threat_indicators(&["198.18.0.2"], &ctx());
        let setup: Vec<String> = stdins(&calls).into_iter().filter(|s| s.contains("add table ip cloudily")).collect();
        assert_eq!(setup.len(), 1);
        assert!(setup[0].contains("type ipv4_addr") && setup[0].contains("hook input"));
        assert_eq!(calls.lock().unwrap().iter().filter(|c| c.0[..3] == ["nft", "add", "rule"]).count(), 1);
    }

    #[test]
    fn nft_batch_rejected_retries_one_by_one() {
        let respond: Responder = Box::new(|_, stdin| match stdin {
            Some(s) if s.starts_with("add element") && s.contains("1.2.3.4/99") => Out { code: 1, stdout: String::new(), stderr: "Error: bad prefix".into() },
            _ => ok("@blocklist"),
        });
        let (mut d, _) = make(Backend::Nftables, respond);
        d.apply_threat_indicators(&["198.18.0.1", "1.2.3.4/99", "198.18.0.2"], &ctx());
        let mut got: Vec<_> = d.active.keys().cloned().collect();
        got.sort();
        assert_eq!(got, ["198.18.0.1", "198.18.0.2"]); // the bad element is isolated, the rest are applied
    }

    #[test]
    fn nft_revoke_deletes_the_set_element() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok("@blocklist")));
        d.apply_threat_indicators(&["198.18.0.7"], &ctx());
        calls.lock().unwrap().clear();
        assert!(d.revoke_rule("198.18.0.7") && !d.active.contains_key("198.18.0.7"));
        assert_eq!(calls.lock().unwrap().last().unwrap().0, ["nft", "delete", "element", "ip", "cloudily", "blocklist", "{ 198.18.0.7 }"]);
        assert!(!d.revoke_rule("198.18.0.7"), "unknown rule");
    }

    #[test]
    fn revoke_treats_an_already_gone_element_as_removed() {
        let respond: Responder = Box::new(|cmd, _| {
            if cmd.get(1) == Some(&"delete") { Out { code: 1, stdout: String::new(), stderr: "Error: No such file or directory".into() } } else { ok("@blocklist") }
        });
        let (mut d, _) = make(Backend::Nftables, respond);
        d.apply_threat_indicators(&["198.18.0.7"], &ctx());
        assert!(d.revoke_rule("198.18.0.7") && d.active.is_empty());
    }

    #[test]
    fn clear_all_flushes_the_set_in_one_call() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok("@blocklist")));
        let ips: Vec<String> = (1..=50).map(|i| format!("198.18.1.{i}")).collect();
        d.apply_threat_indicators(&ips.iter().map(String::as_str).collect::<Vec<_>>(), &ctx());
        calls.lock().unwrap().clear();
        assert_eq!(d.clear_all_rules(), 50);
        assert!(d.active.is_empty());
        let cmds: Vec<Vec<String>> = calls.lock().unwrap().iter().map(|c| c.0.clone()).collect();
        assert_eq!(cmds, [["nft", "flush", "set", "ip", "cloudily", "blocklist"]]);
    }

    #[test]
    fn iptables_batch_is_one_restore_call() {
        let (mut d, calls) = make(Backend::Iptables, Box::new(|_, _| ok("")));
        d.apply_threat_indicators(&["198.18.0.1", "198.18.0.2", "198.18.0.3"], &ctx());
        let c = calls.lock().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, ["iptables-restore", "--noflush"]);
        assert_eq!(c[0].1.as_deref(), Some("*filter\n-I INPUT -s 198.18.0.1 -j DROP\n-I INPUT -s 198.18.0.2 -j DROP\n-I INPUT -s 198.18.0.3 -j DROP\nCOMMIT\n"));
        assert_eq!(d.active["198.18.0.2"].rule_id.as_deref(), Some("iptables_drop_198.18.0.2"));
        drop(c);
        calls.lock().unwrap().clear();
        assert!(d.revoke_rule("198.18.0.2"));
        assert_eq!(calls.lock().unwrap()[0].0, ["iptables", "-D", "INPUT", "-s", "198.18.0.2", "-j", "DROP"]);
    }

    #[test]
    fn a_failed_firewall_call_tracks_nothing() {
        let (mut d, _) = make(Backend::Iptables, Box::new(|_, _| Out { code: 1, stdout: String::new(), stderr: "Permission denied".into() }));
        assert!(d.apply_threat_indicators(&["198.18.0.1"], &ctx()).is_empty() && d.active.is_empty());
        let (mut d, _) = make(Backend::None, Box::new(|_, _| ok("")));
        assert!(d.apply_threat_indicators(&["198.18.0.1"], &ctx()).is_empty());
    }

    #[test]
    fn dry_run_runs_nothing_but_still_tracks() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok("")));
        d.enable_firewall = false;
        assert_eq!(d.apply_threat_indicators(&["198.18.0.1"], &ctx()), ["198.18.0.1"]);
        assert!(calls.lock().unwrap().is_empty() && d.active["198.18.0.1"].rule_id.is_none());
        assert!(d.revoke_rule("198.18.0.1") && calls.lock().unwrap().is_empty());
    }

    #[test]
    fn adopts_what_a_previous_run_left_in_the_nft_set_and_can_remove_it() {
        let listing = "table ip cloudily {\n\tset blocklist {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 198.18.0.1, 198.18.0.2,\n\t\t\t     198.18.0.3 }\n\t}\n\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n\t\tip saddr @blocklist drop\n\t}\n}\n";
        let (mut d, calls) = make(Backend::Nftables, Box::new(move |_, _| ok(listing)));
        let mut adopted = d.adopt_existing();
        adopted.sort();
        assert_eq!(adopted, ["198.18.0.1", "198.18.0.2", "198.18.0.3"]);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(calls.lock().unwrap()[0].0, ["nft", "list", "set", "ip", "cloudily", "blocklist"]);
        assert!(d.adopt_existing().is_empty(), "adopting twice finds nothing new");
        d.apply_threat_indicators(&["198.18.0.2"], &ctx());
        assert!(!calls.lock().unwrap().iter().any(|c| c.1.as_deref().map_or(false, |s| s.starts_with("add element"))), "an adopted address is already blocked");
        d.enable_firewall = false; // enforcement switched off since: the kernel entry must still be removed
        calls.lock().unwrap().clear();
        assert!(d.revoke_rule("198.18.0.1"));
        assert_eq!(calls.lock().unwrap().last().unwrap().0, ["nft", "delete", "element", "ip", "cloudily", "blocklist", "{ 198.18.0.1 }"]);
    }

    #[test]
    fn nothing_to_adopt_on_a_clean_machine_or_with_iptables() {
        let (mut d, _) = make(Backend::Nftables, Box::new(|_, _| Out { code: 1, stdout: String::new(), stderr: "Error: No such file or directory".into() }));
        assert!(d.adopt_existing().is_empty());
        let (mut d, calls) = make(Backend::Iptables, Box::new(|_, _| ok("-A INPUT -s 203.0.113.9/32 -j DROP")));
        assert!(d.adopt_existing().is_empty() && calls.lock().unwrap().is_empty(), "iptables rules are never adopted");
        let (mut d, _) = make(Backend::Nftables, Box::new(|_, _| ok("table ip cloudily { set blocklist { type ipv4_addr flags interval } }")));
        assert!(d.adopt_existing().is_empty(), "an empty set has no elements line");
    }

    #[test]
    fn backend_detection_prefers_nftables_then_iptables() {
        let respond = |nft_ok: bool, ipt_ok: bool| -> Box<dyn FnMut(&[&str], Option<&str>) -> io::Result<Out> + Send> {
            Box::new(move |cmd, _| match cmd[0] {
                "nft" if nft_ok => Ok(ok("")),
                "iptables" if ipt_ok => Ok(ok("")),
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "not installed")),
            })
        };
        struct F(Box<dyn FnMut(&[&str], Option<&str>) -> io::Result<Out> + Send>);
        impl Runner for F {
            fn run(&mut self, cmd: &[&str], stdin: Option<&str>) -> io::Result<Out> {
                (self.0)(cmd, stdin)
            }
        }
        assert_eq!(detect_backend(&mut F(respond(true, true))), Backend::Nftables);
        assert_eq!(detect_backend(&mut F(respond(false, true))), Backend::Iptables);
        assert_eq!(detect_backend(&mut F(respond(false, false))), Backend::None);
    }

    fn spec(id: &str, kind: RateKind, port: Option<u16>) -> RateSpec {
        RateSpec { id: id.into(), kind, port, rate: 20, burst: 40, max: 100 }
    }

    #[test]
    fn nft_ratelimit_script_text() {
        let specs = [spec("a1", RateKind::Syn, Some(22)), spec("b2", RateKind::New, None), spec("c3", RateKind::Udp, Some(53)), spec("d4", RateKind::Icmp, None), spec("e5", RateKind::Conn, Some(80))];
        let s = nft_ratelimit_script(&specs, &["203.0.113.0/24".into(), "198.51.100.7".into()]);
        assert!(s.starts_with("add table ip cloudily\nadd chain ip cloudily ratelimit { type filter hook input priority -20; policy accept; }\nflush chain ip cloudily ratelimit\n"));
        assert!(s.contains("iifname \"lo\" accept\n"));
        assert!(s.contains("ip saddr { 203.0.113.0/24, 198.51.100.7 } accept\n"));
        assert!(s.contains("tcp dport 22 tcp flags & (syn | ack) == syn meter rl_a1 { ip saddr limit rate over 20/second burst 40 packets } counter drop comment \"cloudily:a1\""));
        assert!(s.contains("ct state new meter rl_b2 { ip saddr limit rate over 20/second burst 40 packets } counter drop"));
        assert!(s.contains("udp dport 53 meter rl_c3"));
        assert!(s.contains("meta l4proto icmp meter rl_d4"));
        assert!(s.contains("tcp dport 80 ct state new meter rl_e5 { ip saddr ct count over 100 } counter drop"));
        assert!(!nft_ratelimit_script(&[], &[]).contains("ip saddr {"), "no empty allow rule");
    }

    #[test]
    fn iptables_ratelimit_script_text() {
        let s = iptables_ratelimit_script(&[spec("a1", RateKind::Syn, Some(22)), spec("e5", RateKind::Conn, None)], &["203.0.113.7".into()]);
        assert!(s.starts_with("*filter\n:CLOUDILY_RL - [0:0]\n-A CLOUDILY_RL -i lo -j RETURN\n-A CLOUDILY_RL -s 203.0.113.7 -j RETURN\n"));
        assert!(s.contains("-A CLOUDILY_RL -p tcp --syn --dport 22 -m hashlimit --hashlimit-above 20/second --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name rl_a1 -m comment --comment cloudily:a1 -j DROP"));
        assert!(s.contains("-p tcp --syn -m connlimit --connlimit-above 100 --connlimit-mask 32"));
        assert!(s.ends_with("COMMIT\n"));
    }

    #[test]
    fn ratelimits_are_one_transaction_and_dry_run_runs_nothing() {
        let (mut d, calls) = make(Backend::Nftables, Box::new(|_, _| ok("")));
        assert!(d.set_ratelimits(&[spec("a1", RateKind::Syn, None)], &[]));
        assert_eq!(d.ratelimits, 1);
        assert_eq!(calls.lock().unwrap().len(), 1, "one nft call for the whole set");
        assert!(d.clear_ratelimits() && d.ratelimits == 0);
        assert!(calls.lock().unwrap().last().unwrap().0.join(" ").contains("flush chain ip cloudily ratelimit"));
        let (mut dry, calls) = make(Backend::Nftables, Box::new(|_, _| ok("")));
        dry.enable_firewall = false;
        assert!(dry.set_ratelimits(&[spec("a1", RateKind::Syn, None)], &[]) && dry.ratelimits == 1);
        assert!(calls.lock().unwrap().is_empty());
        let (mut bad, _) = make(Backend::Nftables, Box::new(|_, _| Out { code: 1, stdout: String::new(), stderr: "boom".into() }));
        assert!(!bad.set_ratelimits(&[spec("a1", RateKind::Syn, None)], &[]) && bad.ratelimits == 0, "a refused set is not counted as installed");
    }

    #[test]
    fn indicator_validation_and_timestamp_format() {
        for ok in ["1.2.3.4", "10.0.0.0/8", "203.0.113.250"] {
            assert!(is_valid_indicator(ok), "{ok}");
        }
        for bad in ["", "1.2.3", "1.2.3.256", "1.2.3.4/", "1.2.3.4/123", "a.b.c.d", "1.2.3.4.5", " 1.2.3.4"] {
            assert!(!is_valid_indicator(bad), "{bad}");
        }
        // expected values computed with Python's datetime
        for (secs, micros, want) in [
            (1_795_380_000, 123_456, "2026-11-22T20:40:00.123456+00:00"),
            (0, 0, "1970-01-01T00:00:00.000000+00:00"),
            (951_782_400, 0, "2000-02-29T00:00:00.000000+00:00"), // leap day in a century year
            (1_709_164_800, 0, "2024-02-29T00:00:00.000000+00:00"),
            (4_102_444_799, 0, "2099-12-31T23:59:59.000000+00:00"),
        ] {
            assert_eq!(iso8601_utc(UNIX_EPOCH + Duration::new(secs, micros * 1000)), want);
        }
    }

    #[test]
    fn mitigation_log_line_has_the_python_format() {
        let dir = std::env::temp_dir().join(format!("cloudily-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("mitigations.log");
        let mut d = Defense::new(false, Backend::Nftables, Box::new(Fake { calls: Default::default(), respond: Box::new(|_, _| ok("")) }), Some(log.clone()));
        d.apply_threat_indicators(&["198.18.0.9"], &Context { attack_type: "ddos".into(), score: 0.987654, agent_id: "node-1".into() });
        let text = std::fs::read_to_string(&log).unwrap();
        let rest = text.split_once(' ').unwrap().1;
        assert_eq!(rest, "node-1 BLOCK 198.18.0.9 attack_type=ddos score=0.988 rule_id=None\n");
        std::fs::remove_dir_all(&dir).ok();
    }
}
