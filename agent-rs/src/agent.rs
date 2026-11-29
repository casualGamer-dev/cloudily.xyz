//! The cloudily.xyz agent: sensor + local model + local mitigation + Stellar chain peer, as ONE OUTBOUND-ONLY process (port of cloudboot/agent.py).
//!
//! It opens no listening port and serves nothing. It only calls out: our backend (telemetry, config, commands, artifacts, signing) and the Soroban RPC.
//! Threads: sensor, reaper, config+commands, telemetry, chain subscriber, publish retry; short-lived ones publish a report or learn from one.
//! State lives behind two locks, `st` (decisions, bookkeeping) and `defense` (firewall calls take ~50 ms), and network calls never hold either.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::allowlist::Allowlist;
use crate::corroborate;
use crate::backend::{self, now, verify_command, Backend, Enrollment, RemoteSigner};
use crate::defense::{RateSpec, iso8601_utc, Context, Defense};
use crate::detector::Detector;
use crate::engine::{Config as EngineConfig, Engine, Features, Outcome};
use crate::flowmeter::{Ip, FEATURE_NAMES};
use crate::learn;
use crate::model::{Mlp, Rng, N_IN};
use crate::nginx;
use crate::logwatch::{self, L7Config, L7Engine};
use crate::scan::ScanTracker;
use crate::rules::{plan_blocks, verify_ruleset, Mode};
use crate::updater;
use crate::replay::Replay;
use crate::stellar::{self, verify_model_update, Chain, Res, Threat, PUBLIC_PASSPHRASE, TESTNET_PASSPHRASE};

const ATTACK_DDOS: u32 = 1;
const DEFENSE_BLOCK: u32 = 1;
const MODEL_MAX_BYTES: usize = 5_000_000;
const BATCH_MAX: usize = 2000;
const OUTGOING_MAX: usize = 200;
const TELEMETRY_BATCH: usize = 100; // the backend refuses more events than this in one request (422)
const PAYLOAD_MAX_BYTES: usize = 1_000_000;
const BLOCK_TTL_CAP: f64 = 604_800.0; // 7 days, the longest the backend accepts
const OFFENCE_MEMORY: f64 = 604_800.0; // a source that stays away this long after its last block starts again from the short one

const PUBLISH_PER_MIN: usize = 20; // reports per minute: the public ledger endpoint throttles a source that sends more
const PUBLISH_PAUSE_MAX: f64 = 600.0;

/// Sharing is best-effort, so it never gets to hammer the ledger or the platform: a rate cap, and after a failure a pause that doubles (30 s up to 10 min).
/// A report skipped here is not queued; a later flow from the same attacker triggers it again. ponytail: no queue-priority, only the cap
#[derive(Default)]
struct PublishGate {
    times: VecDeque<f64>,
    fails: u32,
    pause_until: f64,
}

impl PublishGate {
    fn allow(&mut self, t: f64) -> bool {
        if t < self.pause_until {
            return false;
        }
        while self.times.front().map_or(false, |x| t - x >= 60.0) {
            self.times.pop_front();
        }
        if self.times.len() >= PUBLISH_PER_MIN {
            return false;
        }
        self.times.push_back(t);
        true
    }
    fn failed(&mut self, t: f64) {
        self.fails += 1;
        self.pause_until = t + (30.0 * 2f64.powi(self.fails.min(6) as i32 - 1)).min(PUBLISH_PAUSE_MAX);
    }
    fn succeeded(&mut self) {
        self.fails = 0;
        self.pause_until = 0.0;
    }
}

/// Repeat offenders are blocked longer: base, 4x, 16x ... up to the cap. `offences` = blocks of this source that already ran out.
fn escalated_ttl(base: f64, offences: u32) -> f64 {
    (base * 4f64.powi(offences.min(8) as i32)).min(BLOCK_TTL_CAP.max(base))
}

fn env_f64(name: &str, default: f64) -> f64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Settings from the environment (the same names the Python agent reads).
#[derive(Clone, Debug)]
pub struct Env {
    pub sensor: String,
    pub poll: f64,
    pub publish_delay: f64,
    pub publish_retry: f64,
    pub telemetry: f64,
    pub config: f64,
    pub pkt_count_limit: f64,
    pub iface: Option<String>,
    pub max_flows: usize,
    pub max_pending: usize,
    /// Set by the systemd unit that install.sh writes (it also installs the root step that applies a staged update). Off in containers and manual runs.
    pub self_update: bool,
    /// Seconds between update checks in `auto` mode.
    pub update_check: f64,
    pub learn_cooldown: f64, // seconds the model rests after an accepted update (LEARN_COOLDOWN_SEC; short on a demo node)
}

impl Env {
    pub fn from_env() -> Env {
        Env {
            sensor: std::env::var("SENSOR").unwrap_or_else(|_| "capture".into()),
            poll: env_f64("POLL_SEC", 5.0),
            publish_delay: env_f64("PUBLISH_DELAY_SEC", 1.5),
            publish_retry: env_f64("PUBLISH_RETRY_SEC", 30.0),
            telemetry: env_f64("TELEMETRY_SEC", 5.0),
            config: env_f64("CONFIG_SEC", 10.0),
            pkt_count_limit: env_f64("HEURISTIC_PKT_COUNT", 5000.0),
            iface: std::env::var("CAPTURE_IFACE").ok().filter(|s| !s.is_empty()),
            max_flows: env_f64("CAPTURE_MAX_FLOWS", 50_000.0) as usize,
            max_pending: env_f64("CAPTURE_MAX_PENDING", 20_000.0) as usize,
            self_update: std::env::var("CLOUDILY_SELF_UPDATE").as_deref() == Ok("1"),
            update_check: env_f64("UPDATE_CHECK_SEC", 3600.0),
            learn_cooldown: env_f64("LEARN_COOLDOWN_SEC", learn::COOLDOWN_SECS as f64),
        }
    }
}

/// Where the agent keeps its state (`agent.json`, `model.bin`, `trust.json`, `outbox.json`, `mitigations.log`).
pub fn home_dir() -> PathBuf {
    std::env::var("CLOUDBOOT_HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into())).join(".cloudboot"))
}

/// A directory of model files that overrides the ones compiled into the binary (`CLOUDBOOT_MODELS`); None means use the embedded ones.
/// Only an explicit setting counts: looking in the working directory would let a stray `models/` folder replace the model.
pub fn models_dir() -> Option<PathBuf> {
    std::env::var("CLOUDBOOT_MODELS").ok().filter(|d| !d.is_empty()).map(PathBuf::from)
}

pub fn ip_str(ip: Ip) -> String {
    std::net::Ipv4Addr::from(ip).to_string()
}

pub fn parse_ip(s: &str) -> Option<Ip> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

fn log_time() -> String {
    let t = iso8601_utc(std::time::SystemTime::now()); // 2026-11-22T20:00:00.123456+00:00
    format!("{} {},{}", &t[..10], &t[11..19], &t[20..23])
}

struct Settings {
    min_confirms: usize,
    min_severity: u32,
    block_ttl: f64,
    trust_ban: i64,
    share_threats: bool,
    share_events: bool,
}

#[derive(Default, Clone)]
struct Stats {
    published: u64,
    learned: u64,
    skipped: u64,
    model_updates: u64,
    l7_lines: u64,
    l7_hits: u64,
    /// Detections per rule since the agent started (ssh-bruteforce, port-scan, scanner-ua, ...): what the dashboard shows as rule activity.
    rule_hits: std::collections::BTreeMap<String, u64>,
}

/// Where this node stands on self-update.
#[derive(Default)]
struct UpdateInfo {
    /// auto | manual | pinned (from the dashboard)
    mode: String,
    /// idle | staged | rolled_back
    state: String,
    last_error: String,
    /// versions that were rolled back here: never tried again
    bad: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
struct OutboxItem {
    digest: String,
    uri: String,
    score: f64,
}

/// What the signed rule set from the dashboard says, and what this node has done about it.
struct Control {
    mode: Mode,
    kill: bool,
    /// Sequence number of the last document applied (persisted: a replayed older document is refused, also after a restart).
    seq: i64,
    seen: bool,
    /// Block target -> rule id, for blocks the backend knows about. Only these are removed when their rule leaves the signed set.
    managed: HashMap<String, String>,
    /// Addresses already proposed and until when, so one attacker is proposed once, not once per flow.
    proposed: HashMap<String, f64>,
    ratelimits: Vec<RateSpec>,
}

struct State {
    settings: Settings,
    update: UpdateInfo,
    ctl: Control,
    engine: Engine,
    detector: Detector,
    stats: Stats,
    events: VecDeque<Value>,
    outgoing: VecDeque<Value>,
    trust: HashMap<String, i64>,
    outbox: HashMap<String, OutboxItem>,
    learned: HashMap<String, Threat>,
    pending: HashMap<String, Threat>,
    expiry: HashMap<String, f64>,
    /// Source -> (blocks that ran out, when the last one did). In memory only: a restart forgives everyone once.
    offences: HashMap<String, (u32, f64)>,
    pubgate: PublishGate,
    cursor: u64,
    submitted_round: i64,
    anchor: Option<Vec<Features>>,
    rng: Rng,
    corro: corroborate::Corroboration,
}

impl State {
    /// How long the next block on this source should last.
    fn next_ttl(&self, ips: &str) -> f64 {
        let n = self.offences.get(ips).filter(|(_, at)| now() - at < OFFENCE_MEMORY).map_or(0, |(n, _)| *n);
        escalated_ttl(self.settings.block_ttl, n)
    }
}

pub struct Agent {
    pub env: Env,
    pub home: PathBuf,
    name: String,
    backend: Arc<Backend>,
    chain: Arc<Chain>,
    replay: Replay,
    defense: Mutex<Defense>,
    l7: Mutex<L7Engine>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only the Linux sensor loop feeds it
    scan: Mutex<ScanTracker>,
    st: Mutex<State>,
    learn_lock: Mutex<()>,
    chain_page: std::sync::atomic::AtomicU32, // records per chain read: starts at 50, shrinks when a read exceeds the ledger-entry limit
    learn_buf: Mutex<Vec<Features>>, // attack samples that arrived during the cooldown, trained on together once it ends
    #[cfg(target_os = "linux")]
    capture: Mutex<Option<crate::sensor::Capture>>,
    started: Instant,
    cpu: Mutex<Option<(u64, u64)>>,
}

fn load_json<T: for<'a> Deserialize<'a> + Default>(path: &Path) -> T {
    fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn features_json(f: &Features) -> Value {
    let mut m = Map::new();
    for (n, v) in FEATURE_NAMES.iter().zip(f) {
        if v.is_finite() {
            m.insert((*n).into(), json!(v));
        }
    }
    Value::Object(m)
}

/// A peer's sample (JSON object of named features) as a feature vector: unknown keys are ignored, missing or non-finite values are 0.
fn features_from(v: &Value) -> Option<Features> {
    let o = v.as_object()?;
    let mut f = [0f64; 45];
    for (i, n) in FEATURE_NAMES.iter().enumerate() {
        if let Some(x) = o.get(*n).and_then(|x| x.as_f64()).filter(|x| x.is_finite()) {
            f[i] = x;
        }
    }
    Some(f)
}

impl Agent {
    /// Load everything (enrollment, model, replay data), fetch the config once and sync the global model when sharing is on. Does not start threads.
    pub fn new(home: &Path, models: Option<&Path>, env: Env) -> Res<Arc<Agent>> {
        let rec = backend::load_enrollment(home)?;
        fs::create_dir_all(home)?;
        std::env::set_var("MITIGATIONS_PATH", home.join("mitigations.log"));
        let mut detector = match models {
            Some(m) => Detector::load(&m.join("cloudboot.bin"), &m.join("cloudboot_meta.json"))?,
            None => Detector::embedded()?,
        };
        if let Ok(b) = fs::read(home.join("model.bin")) {
            detector.net = Mlp::from_bytes(&b, N_IN)?; // keep what this node has learned across restarts
        }
        let replay = match models {
            Some(m) => Replay::load(&m.join("replay_sample.cbr"))?,
            None => Replay::embedded()?,
        };
        let backend = Arc::new(Backend::new(rec.clone())?);
        let passphrase = if rec.testnet { TESTNET_PASSPHRASE } else { PUBLIC_PASSPHRASE };
        let signer = RemoteSigner { address: rec.address.clone(), backend: backend.clone() };
        let chain = Arc::new(Chain::new(&rec.rpc_url, &rec.contract_id, &std::env::var("STELLAR_NETWORK_PASSPHRASE").unwrap_or_else(|_| passphrase.into()), &rec.address, Some(Box::new(signer)))?);
        let engine = Engine::new(EngineConfig { pkt_count_limit: env.pkt_count_limit, ..Default::default() }, Allowlist::detect_or_default());
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64);
        let st = State {
            update: UpdateInfo { mode: "manual".into(), state: "idle".into(), ..Default::default() },
            ctl: Control {
                mode: Mode::Off,
                kill: false,
                seq: fs::read_to_string(home.join("ruleset_seq")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0),
                seen: false,
                managed: HashMap::new(),
                proposed: HashMap::new(),
                ratelimits: Vec::new(),
            },
            settings: Settings { min_confirms: 2, min_severity: 60, block_ttl: 3600.0, trust_ban: -3, share_threats: false, share_events: false },
            engine,
            detector,
            stats: Stats::default(),
            events: VecDeque::new(),
            outgoing: VecDeque::new(),
            trust: load_json(&home.join("trust.json")),
            outbox: load_json(&home.join("outbox.json")),
            learned: HashMap::new(),
            pending: HashMap::new(),
            expiry: HashMap::new(),
            offences: HashMap::new(),
            pubgate: PublishGate::default(),
            cursor: 0,
            submitted_round: -1,
            anchor: None,
            rng: Rng::new(seed),
            corro: Default::default(),
        };
        let agent = Arc::new(Agent {
            name: if rec.name.is_empty() { "node".into() } else { rec.name.clone() },
            env,
            home: home.into(),
            backend,
            chain,
            replay,
            defense: Mutex::new(Defense::system(false, Some(home.join("mitigations.log")))), // dry-run until the dashboard says enforce
            l7: Mutex::new(L7Engine::new(L7Config::default())),
            scan: Mutex::new(ScanTracker::new()),
            st: Mutex::new(st),
            learn_lock: Mutex::new(()),
            chain_page: std::sync::atomic::AtomicU32::new(50),
            learn_buf: Mutex::new(load_json::<Vec<Value>>(&home.join("learn_buf.json")).iter().filter_map(features_from).collect()),
            #[cfg(target_os = "linux")]
            capture: Mutex::new(None),
            started: Instant::now(),
            cpu: Mutex::new(None),
        });
        match agent.backend.config() {
            Ok(c) => {
                agent.apply_config(&c["config"]);
                agent.apply_ruleset(&c["ruleset"]);
            }
            Err(e) => eprintln!("{} cloudboot could not fetch config, using safe defaults: {e}", log_time()),
        }
        agent.adopt_leftover_blocks();
        if agent.st.lock().unwrap().settings.share_threats {
            if let Err(e) = agent.sync_global_model() {
                eprintln!("{} cloudboot could not sync global model from chain: {e}", log_time());
            }
        }
        agent.emit("system", format!("agent {} online as {} ({})", agent.name, rec.address, agent.mode()), json!({}));
        Ok(agent)
    }

    /// Blocks a previous run left in the kernel (it crashed or was killed): track them and give them a fresh TTL so they expire like any other block.
    fn adopt_leftover_blocks(&self) {
        let adopted = self.defense.lock().unwrap().adopt_existing();
        if adopted.is_empty() {
            return;
        }
        let mut st = self.st.lock().unwrap();
        let until = now() + st.settings.block_ttl;
        for ips in &adopted {
            if let Some(ip) = parse_ip(ips) {
                st.expiry.insert(ips.clone(), until);
                st.engine.mark_blocked(ip);
            }
        }
        let ttl = st.settings.block_ttl as u64;
        drop(st);
        self.emit("system", format!("adopted {} blocked address(es) left by a previous run; they expire in {ttl} s unless seen again", adopted.len()), json!({}));
    }

    pub fn mode(&self) -> &'static str {
        let st = self.st.lock().unwrap();
        if st.ctl.kill {
            return "killed";
        }
        match st.ctl.mode {
            Mode::Off => "dry-run",
            Mode::Approve => "approve",
            Mode::Auto => "enforce",
        }
    }

    fn emit(&self, ty: &str, message: String, extra: Value) {
        let ts = now();
        let mut ev = json!({"type": ty, "timestamp": ts, "ts": ts, "message": message});
        if let (Some(o), Some(e)) = (ev.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        eprintln!("{} cloudboot {ty}: {}", log_time(), ev["message"].as_str().unwrap_or(""));
        let mut st = self.st.lock().unwrap();
        if st.events.len() == 500 {
            st.events.pop_front();
        }
        st.events.push_back(ev.clone());
        if st.settings.share_events {
            while st.outgoing.len() >= OUTGOING_MAX {
                st.outgoing.pop_front(); // `>=`, not `==`: a requeued failed batch can push the length past the cap, and `==` then never trims again
            }
            st.outgoing.push_back(ev); // what leaves the machine is governed by share_events
        }
    }

    /// Settings pushed from the dashboard.
    pub fn apply_config(&self, c: &Value) {
        let mut st = self.st.lock().unwrap();
        let s = &mut st.settings;
        s.min_confirms = c["min_confirmations"].as_u64().map_or(s.min_confirms, |v| v as usize);
        s.min_severity = c["min_severity"].as_u64().map_or(s.min_severity, |v| v as u32);
        s.block_ttl = c["block_ttl_sec"].as_f64().unwrap_or(s.block_ttl);
        s.trust_ban = c["trust_ban_threshold"].as_i64().unwrap_or(s.trust_ban);
        s.share_threats = c["share_threats"].as_bool().unwrap_or(false);
        s.share_events = c["share_events"].as_bool().unwrap_or(false);
        let share = s.share_threats;
        st.engine.cfg.threshold = c["malicious_threshold"].as_f64().map_or(st.engine.cfg.threshold, |v| v as f32);
        st.engine.cfg.publish_min_hits = c["publish_min_hits"].as_u64().map_or(st.engine.cfg.publish_min_hits, |v| v as u32);
        st.engine.cfg.block_min_hits = c["block_min_hits"].as_u64().map_or(st.engine.cfg.block_min_hits, |v| (v as u32).max(1));
        st.engine.cfg.hit_window_sec = c["hit_window_sec"].as_f64().map_or(st.engine.cfg.hit_window_sec, |v| v.clamp(10.0, 3600.0));
        st.engine.cfg.publish_enabled = share;
        drop(st);
        if let Some(m) = c["update"]["mode"].as_str().filter(|m| matches!(*m, "auto" | "manual" | "pinned")) {
            self.st.lock().unwrap().update.mode = m.to_string();
        }
        if c["l7"].is_object() {
            self.l7.lock().unwrap().cfg.apply(&c["l7"]);
        }
        if c["mode"].as_str().and_then(Mode::parse).is_none() {
            // an older backend: no modes, only an enforce switch
            if let Some(e) = c["enforce"].as_bool() {
                self.st.lock().unwrap().ctl.mode = if e { Mode::Auto } else { Mode::Off };
                self.defense.lock().unwrap().enable_firewall = e && cfg!(target_os = "linux");
            }
        }
    }

    // ------------------------------------------------------------ the control plane: signed rule set, modes, kill switch

    /// Make the kernel match the signed rule set from the dashboard. Everything not in it is removed; the kill switch removes everything.
    pub fn apply_ruleset(self: &Arc<Self>, v: &Value) {
        if !v.is_object() {
            return; // an older backend
        }
        let Some(rs) = verify_ruleset(v, &self.backend.rec.node_id, &self.backend.rec.platform_pubkey) else {
            return eprintln!("{} cloudboot rules: signature check failed, document ignored", log_time());
        };
        {
            let mut st = self.st.lock().unwrap();
            if rs.seq < st.ctl.seq {
                return eprintln!("{} cloudboot rules: older document (seq {} < {}) ignored", log_time(), rs.seq, st.ctl.seq);
            }
            if rs.seq == st.ctl.seq && st.ctl.seen {
                return; // nothing new
            }
            let (was_mode, was_kill) = (st.ctl.mode, st.ctl.kill);
            st.ctl.mode = rs.mode;
            st.ctl.kill = rs.kill;
            st.ctl.seq = rs.seq;
            st.ctl.seen = true;
            st.engine.allow.set_extra(&rs.allow);
            drop(st);
            let _ = fs::write(self.home.join("ruleset_seq"), rs.seq.to_string());
            if was_mode != rs.mode || was_kill != rs.kill {
                self.emit("system", format!("control: mode {}{}", rs.mode.as_str(), if rs.kill { " (KILL SWITCH ON)" } else { "" }), json!({}));
            }
        }
        // the signed set decides what is enforced; the mode only gates what this node starts on its own
        self.defense.lock().unwrap().enable_firewall = cfg!(target_os = "linux");
        if rs.kill {
            return self.kill_all();
        }
        let active: std::collections::HashSet<String> = self.defense.lock().unwrap().active.keys().cloned().collect();
        let managed = self.st.lock().unwrap().ctl.managed.clone();
        let (add, remove) = plan_blocks(&rs.blocks, &active, &managed);
        for target in remove {
            self.unblock_target(&target);
            self.emit("mitigation", format!("rule for {target} ended (dashboard)"), json!({"src_ip": target, "mitigation": "unblock"}));
        }
        for b in add {
            let ctx = Context { attack_type: "rule".into(), score: 1.0, agent_id: b.id.clone() };
            let ok = {
                let mut d = self.defense.lock().unwrap();
                d.apply_threat_indicators(&[b.target.as_str()], &ctx);
                d.active.contains_key(&b.target)
            };
            if ok {
                let mut st = self.st.lock().unwrap();
                st.ctl.managed.insert(b.target.clone(), b.id.clone());
                if let Some(ip) = parse_ip(&b.target) {
                    st.engine.mark_blocked(ip);
                }
                drop(st);
                self.emit("mitigation", format!("blocked {} (rule {}, dashboard)", b.target, b.id), json!({"src_ip": b.target, "mitigation": "block_ip", "mode": self.mode()}));
            } else {
                let _ = self.backend.report_rule(&b.id, "failed"); // the firewall refused it: say so instead of pretending
            }
        }
        // expiry of every managed block follows the document, so node and dashboard agree on when it ends
        {
            let mut st = self.st.lock().unwrap();
            for b in &rs.blocks {
                if st.ctl.managed.get(&b.target) == Some(&b.id) {
                    if b.expires > 0 {
                        st.expiry.insert(b.target.clone(), b.expires as f64);
                    } else {
                        st.expiry.remove(&b.target);
                    }
                }
            }
        }
        let changed = self.st.lock().unwrap().ctl.ratelimits != rs.ratelimits;
        if changed {
            let ok = self.defense.lock().unwrap().set_ratelimits(&rs.ratelimits, &rs.allow);
            if ok {
                self.st.lock().unwrap().ctl.ratelimits = rs.ratelimits.clone();
                self.emit("system", format!("rate limits: {} rule(s) active", rs.ratelimits.len()), json!({}));
            } else {
                eprintln!("{} cloudboot rules: the firewall refused the rate-limit rules", log_time());
                for r in &rs.ratelimits {
                    let _ = self.backend.report_rule(&r.id, "failed");
                }
            }
        }
    }

    /// The kill switch: remove every block and rate limit this node enforces, and forget what it proposed.
    fn kill_all(&self) {
        let ips: Vec<String> = self.defense.lock().unwrap().active.keys().cloned().collect();
        let (removed, rl_ok) = {
            let mut d = self.defense.lock().unwrap();
            (d.clear_all_rules(), d.clear_ratelimits())
        };
        let mut st = self.st.lock().unwrap();
        for t in &ips {
            if let Some(ip) = parse_ip(t) {
                st.engine.unblock(ip);
            }
        }
        st.expiry.clear();
        st.ctl.managed.clear();
        st.ctl.proposed.clear();
        st.ctl.ratelimits.clear();
        drop(st);
        self.emit("system", format!("KILL SWITCH: removed {removed} block(s) and all rate limits{}", if rl_ok { "" } else { " (rate-limit removal failed)" }), json!({}));
    }

    /// The one gate every automatic block passes. off: nothing is enforced. approve: propose it and wait for a person. auto: enforce now and tell the dashboard.
    fn request_block(self: &Arc<Self>, ip: Ip, score: f64, attack_type: &str, agent_id: &str, source: &str, reason: &str) -> bool {
        let (mode, kill) = {
            let st = self.st.lock().unwrap();
            (st.ctl.mode, st.ctl.kill)
        };
        if kill {
            return false;
        }
        match mode {
            Mode::Off => false,
            Mode::Approve => {
                if self.propose(ip, source, reason, Mode::Approve) {
                    self.emit("mitigation", format!("proposed blocking {} (waiting for approval)", ip_str(ip)), json!({"src_ip": ip_str(ip), "mitigation": "propose", "mode": "approve"}));
                }
                false
            }
            Mode::Auto => {
                let ok = self.block(ip, score, attack_type, agent_id, None);
                if ok {
                    self.propose(ip, source, reason, Mode::Auto);
                }
                ok
            }
        }
    }

    /// Tell the dashboard about a block, once per address per hour, off the sensor thread. Returns whether a proposal was started.
    fn propose(self: &Arc<Self>, ip: Ip, source: &str, reason: &str, mode: Mode) -> bool {
        let ips = ip_str(ip);
        let ttl = {
            let mut st = self.st.lock().unwrap();
            let t = now();
            st.ctl.proposed.retain(|_, until| *until > t);
            if st.ctl.proposed.contains_key(&ips) {
                return false;
            }
            st.ctl.proposed.insert(ips.clone(), t + 3600.0);
            if mode == Mode::Approve {
                st.engine.mark_blocked(ip); // one proposal per attacker, not one per flow
            }
            st.expiry.get(&ips).map_or_else(|| st.next_ttl(&ips), |e| (e - t).max(60.0)) as u64 // a block already in force: tell the dashboard the same length
        };
        let (me, source, reason) = (self.clone(), source.to_string(), reason.to_string());
        thread::spawn(move || {
            for attempt in 0..3u64 {
                match me.backend.propose_rule(&ips, &source, &reason, ttl) {
                    Ok(r) => {
                        if let (Some(id), Some("active")) = (r["id"].as_str(), r["state"].as_str()) {
                            me.st.lock().unwrap().ctl.managed.insert(ips.clone(), id.to_string());
                        }
                        return;
                    }
                    Err(e) => {
                        eprintln!("{} cloudboot rules: could not tell the dashboard about {ips}: {e}", log_time());
                        thread::sleep(Duration::from_secs(5 * (attempt + 1)));
                    }
                }
            }
            me.st.lock().unwrap().ctl.proposed.remove(&ips); // a later flow may try again
        });
        true
    }

    /// Counts a log line, and says whether its source is one we never act on (this machine, the LAN, resolvers, the dashboard allowlist).
    fn never_act_on(&self, ip: Ip) -> bool {
        let mut st = self.st.lock().unwrap();
        st.stats.l7_lines += 1;
        st.engine.allow.contains(ip)
    }

    /// A rule found an attacker: say so, and hand the address to the one gate every automatic block passes (mode, allowlist, approval, kill switch).
    fn handle_detection(self: &Arc<Self>, d: logwatch::Detection) {
        if self.l7.lock().unwrap().cfg.disabled.iter().any(|r| r == d.rule) {
            return; // switched off from the dashboard
        }
        {
            let mut st = self.st.lock().unwrap();
            st.stats.l7_hits += 1;
            *st.stats.rule_hits.entry(d.rule.to_string()).or_insert(0) += 1;
        }
        let ips = ip_str(d.ip);
        let scan = matches!(d.rule, "port-scan" | "syn-scan");
        let kind = if scan { "network scan" } else if d.rule.starts_with("ssh") { "SSH attack" } else { "web attack" };
        self.emit("attack", format!("{kind} from {ips}: {} ({})", d.rule, d.reason), json!({"src_ip": ips, "score": 0.95, "severity": "high", "rule": d.rule}));
        let model_score = self.st.lock().unwrap().corro.note_rule(d.ip, format!("{}: {}", d.rule, d.reason), now());
        let (score, reason) = match model_score {
            Some(m) => {
                self.emit("attack", format!("corroborated attack from {ips}: the model (score {m:.2}) and the {} rule both flagged it", d.rule), json!({"src_ip": ips, "score": 0.99, "severity": "high", "corroborated": true}));
                (0.99, format!("{}; the model also flagged it (score {m:.2})", d.reason))
            }
            None => (0.95, d.reason.clone()),
        };
        if !self.st.lock().unwrap().engine.is_blocked(d.ip) && self.request_block(d.ip, score, "l7", &self.name, &format!("{}:{}", if scan { "flow" } else { "log" }, d.rule), &reason) {
            self.emit("mitigation", format!("blocked {ips} locally ({})", self.mode()), json!({"src_ip": ips, "mitigation": "block_ip", "mode": self.mode()}));
        }
    }

    /// Follow the web server's access logs and the SSH daemon's log (`CLOUDILY_LOGS`, comma separated) and turn attackers found in them into blocks through the same gate.
    fn logwatch_loop(self: &Arc<Self>) {
        let paths = logwatch::paths_from_env();
        if paths.is_empty() {
            return; // nothing configured: this thread simply ends
        }
        eprintln!("{} cloudboot logs: watching {}", log_time(), paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
        let mut tails: Vec<logwatch::Tail> = paths.iter().map(|p| logwatch::Tail::new(p)).collect();
        loop {
            for t in tails.iter_mut() {
                for line in t.poll() {
                    // a web access log line (nginx, Apache) or a line from the SSH daemon's log (auth.log, secure)
                    let found = if let Some(l) = logwatch::parse_combined(&line) {
                        if self.never_act_on(l.ip) {
                            continue;
                        }
                        self.l7.lock().unwrap().observe(&l, now())
                    } else if let Some(ev) = logwatch::parse_sshd(&line) {
                        let (logwatch::SshEvent::Failure(ip) | logwatch::SshEvent::Accepted(ip)) = ev;
                        if self.never_act_on(ip) {
                            continue;
                        }
                        self.l7.lock().unwrap().observe_ssh(&ev, now())
                    } else {
                        continue;
                    };
                    if let Some(d) = found {
                        self.handle_detection(d);
                    }
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    // ------------------------------------------------------------ signed self-update

    fn update_dir(&self) -> PathBuf {
        self.home.join("update")
    }

    fn update_failed(&self, msg: String) {
        eprintln!("{} cloudboot update: {msg}", log_time());
        self.st.lock().unwrap().update.last_error = msg.chars().take(200).collect();
    }

    /// Fetch, verify and STAGE a release; the service restarts and (under systemd) a root step installs it after the installed binary re-verified it.
    /// `wanted` = a version an administrator asked for (rollout percentage does not apply); None = follow the channel (needs to be inside the rollout).
    fn try_update(self: &Arc<Self>, wanted: Option<&str>) {
        if !self.env.self_update {
            return self.emit("system", "self-update is not enabled on this node (it is on when installed by install.sh under systemd)".into(), json!({}));
        }
        let res: Res<Option<String>> = (|| {
            let arch = updater::arch();
            let offer = match wanted {
                Some(v) => self.backend.release_one(v, arch)?,
                None => self.backend.release_latest(arch)?,
            };
            if offer["none"].as_bool() == Some(true) || (wanted.is_none() && offer["eligible"].as_bool() != Some(true)) {
                return Ok(None); // nothing newer is offered to this node yet
            }
            let (manifest, sig) = (offer["manifest"].as_str().ok_or("no manifest")?, offer["signature"].as_str().ok_or("no signature")?);
            let m = updater::verify_manifest(manifest, sig, updater::RELEASE_PUBKEY_HEX).ok_or("the release manifest is not signed by the release key: refused")?;
            if !updater::is_newer(&m.version, updater::VERSION) {
                return Ok(None);
            }
            if self.st.lock().unwrap().update.bad.contains(&m.version) {
                return Err(format!("{} was rolled back on this node before: not trying it again", m.version).into());
            }
            let b = m.binaries.get(arch).ok_or("no build for this architecture")?;
            let file = self.backend.download_release(offer["url"].as_str().ok_or("no url")?, b.size as usize)?;
            updater::check_staged(&file, &m, updater::VERSION)?;
            let dir = self.update_dir();
            fs::create_dir_all(&dir)?;
            let tmp = dir.join("staged.tmp");
            fs::write(&tmp, &file)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
            }
            // the new binary must at least start and say its own version
            let out = std::process::Command::new(&tmp).arg("version").output()?;
            if !String::from_utf8_lossy(&out.stdout).contains(&m.version) {
                let _ = fs::remove_file(&tmp);
                return Err("the downloaded binary does not report the version its manifest promises".into());
            }
            fs::write(dir.join("manifest.json"), manifest)?;
            fs::write(dir.join("manifest.sig"), sig)?;
            fs::rename(&tmp, dir.join("staged"))?;
            Ok(Some(m.version))
        })();
        match res {
            Ok(Some(v)) => {
                {
                    let mut st = self.st.lock().unwrap();
                    st.update.state = "staged".into();
                    st.update.last_error.clear();
                }
                self.emit("system", format!("update {} -> {v} downloaded and verified; restarting to install it", updater::VERSION), json!({}));
                let batch: Vec<Value> = self.st.lock().unwrap().outgoing.drain(..).collect();
                let _ = self.backend.telemetry(&self.status(), &batch); // tell the dashboard before going down
                thread::sleep(Duration::from_secs(1));
                std::process::exit(0); // systemd restarts us; its root pre-start step installs the staged file
            }
            Ok(None) => {}
            Err(e) => self.update_failed(e.to_string()),
        }
    }

    /// Follows the channel in `auto` mode, and confirms a freshly installed version once it has proven itself.
    fn update_loop(self: &Arc<Self>) {
        let dir = self.update_dir();
        // a rollback the root step recorded: remember the bad version so it is never tried again here
        if let Ok(t) = fs::read_to_string(dir.join("rolled_back.json")) {
            if let Some(v) = serde_json::from_str::<Value>(&t).ok().and_then(|j| j["version"].as_str().map(String::from)) {
                let mut st = self.st.lock().unwrap();
                st.update.bad.push(v.clone());
                st.update.state = "rolled_back".into();
                st.update.last_error = format!("version {v} did not stay healthy and was rolled back");
            }
            let _ = fs::remove_file(dir.join("rolled_back.json"));
            let bad = self.st.lock().unwrap().update.bad.clone();
            let _ = fs::write(dir.join("bad_versions.json"), serde_json::to_vec(&bad).unwrap_or_default());
        } else if let Ok(b) = fs::read(dir.join("bad_versions.json")) {
            self.st.lock().unwrap().update.bad = serde_json::from_slice(&b).unwrap_or_default();
        }
        let started = Instant::now();
        let jitter = (self.backend.rec.node_id.bytes().fold(0u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64)) % 300) as f64; // spreads the fleet out
        let mut next_check = now() + (30.0 + jitter).min(self.env.update_check);
        loop {
            // a trial release becomes permanent after 90 s of staying up (the root step rolls back a release that keeps failing before that)
            if dir.join("trial.json").exists() && started.elapsed() > Duration::from_secs(90) {
                let v = fs::read_to_string(dir.join("trial.json")).unwrap_or_default();
                let _ = fs::remove_file(dir.join("trial.json"));
                let _ = fs::remove_file(dir.join("trial.starts"));
                self.emit("system", format!("update confirmed healthy: now running {} ({})", updater::VERSION, v.trim()), json!({}));
            }
            if now() >= next_check {
                next_check = now() + self.env.update_check;
                if self.st.lock().unwrap().update.mode == "auto" {
                    self.try_update(None);
                }
            }
            thread::sleep(Duration::from_secs(5));
        }
    }

    /// Remove a block by its target (an address or a network) and forget it.
    fn unblock_target(&self, target: &str) -> bool {
        match parse_ip(target) {
            Some(ip) => self.unblock(ip),
            None => {
                let ok = self.defense.lock().unwrap().revoke_rule(target);
                let mut st = self.st.lock().unwrap();
                st.expiry.remove(target);
                st.ctl.managed.remove(target);
                ok
            }
        }
    }

    // ------------------------------------------------------------ detect + local mitigation + publish

    /// Score a batch of flows (one forward pass) when the caller has no scores yet, then decide each flow under one lock.
    fn decide(&self, items: &[(Ip, Features, Option<String>)], scores: Option<Vec<f32>>) -> Vec<Outcome> {
        let mut st = self.st.lock().unwrap();
        let scores = scores.unwrap_or_else(|| {
            let raw: Vec<f32> = items.iter().flat_map(|(_, f, _)| f.iter().map(|&x| x as f32)).collect();
            st.detector.score(&raw)
        });
        items
            .iter()
            .zip(scores)
            .map(|((ip, f, fam), sc)| {
                let o = st.engine.on_flow(*ip, f, sc);
                if let Some(fam) = fam.as_deref().filter(|f| !f.is_empty() && *f != "Benign") {
                    st.engine.note_family(*ip, fam);
                }
                o
            })
            .collect()
    }

    /// Side effects of one decision: events, the local block, and a report when it is time to share.
    fn act(self: &Arc<Self>, ip: Ip, o: Outcome) {
        if !o.malicious {
            return;
        }
        let ips = ip_str(ip);
        self.emit("attack", format!("attack from {ips}"), json!({"src_ip": ips, "score": (o.score * 1000.0).round() / 1000.0, "severity": "high"}));
        // a rule saw this source too: two witnesses are enough to act even before the model has flagged enough flows on its own
        let rule_text = self.st.lock().unwrap().corro.note_model(ip, o.score, now());
        let corroborated = rule_text.is_some() && !self.st.lock().unwrap().engine.is_blocked(ip);
        let reason = match &rule_text {
            Some(r) => {
                self.emit("attack", format!("corroborated attack from {ips}: the model (score {:.2}) and a rule ({r}) both flagged it", o.score), json!({"src_ip": ips, "score": 0.99, "severity": "high", "corroborated": true}));
                format!("model score {:.2} and {r}", o.score)
            }
            None => format!("model score {:.2}", o.score),
        };
        if (o.block || corroborated) && self.request_block(ip, if rule_text.is_some() { 0.99 } else { o.score as f64 }, "ddos", &self.name, "model", &reason) {
            self.emit("mitigation", format!("blocked {ips} locally ({})", self.mode()), json!({"src_ip": ips, "mitigation": "block_ip", "mode": self.mode()}));
        }
        if o.publish {
            let me = self.clone();
            thread::spawn(move || me.publish(ip, o.score));
        }
    }

    fn handle_flow(self: &Arc<Self>, ip: Ip, f: Features, family: Option<String>, score: Option<f32>) {
        let o = self.decide(&[(ip, f, family)], score.map(|s| vec![s]))[0];
        self.act(ip, o);
    }

    /// Block a source (never ourselves, the LAN or a resolver). Returns whether it is now blocked.
    fn block(&self, ip: Ip, score: f64, attack_type: &str, agent_id: &str, ttl: Option<f64>) -> bool {
        let ips = ip_str(ip);
        if self.st.lock().unwrap().engine.allow.contains(ip) {
            return false;
        }
        let ok = {
            let mut d = self.defense.lock().unwrap();
            d.apply_threat_indicators(&[ips.as_str()], &Context { attack_type: attack_type.into(), score: score as f32, agent_id: agent_id.into() });
            d.active.contains_key(&ips)
        };
        if ok {
            let mut st = self.st.lock().unwrap();
            let ttl = ttl.unwrap_or_else(|| st.next_ttl(&ips));
            st.expiry.insert(ips, now() + ttl);
            st.engine.mark_blocked(ip);
        }
        ok
    }

    fn unblock(&self, ip: Ip) -> bool {
        let ips = ip_str(ip);
        let ok = self.defense.lock().unwrap().revoke_rule(&ips);
        let mut st = self.st.lock().unwrap();
        st.expiry.remove(&ips);
        st.learned.remove(&ips);
        st.ctl.managed.remove(&ips);
        st.engine.unblock(ip);
        ok
    }

    fn publish(self: &Arc<Self>, ip: Ip, score: f32) {
        if !self.st.lock().unwrap().pubgate.allow(now()) {
            self.st.lock().unwrap().engine.unpublish(ip); // paused or over the cap: a later flow tries again
            return;
        }
        thread::sleep(Duration::from_secs_f64(self.env.publish_delay)); // batch window: one report per burst, with every flow of the burst attached
        let ips = ip_str(ip);
        let (flows, family) = {
            let st = self.st.lock().unwrap();
            (st.engine.recent_flows(ip).copied().collect::<Vec<Features>>(), st.engine.family(ip).map(String::from))
        };
        let samples: Vec<Value> = flows.iter().map(features_json).collect();
        let payload = json!({"src_ip": ips, "score": score, "reporter": self.name, "family": family, "defense": "block", "ts": now(), "samples": samples});
        let body = serde_json::to_vec(&payload).unwrap_or_default(); // object keys are sorted: the same bytes for the same report
        let digest: [u8; 32] = Sha256::digest(&body).into();
        let uri = match self.backend.upload(&body) {
            Ok(u) => u, // the report lives on the platform; only its hash + URL go on-chain
            Err(e) => {
                self.st.lock().unwrap().engine.unpublish(ip);
                self.emit("system", format!("report upload failed for {ips}: {e}"), json!({}));
                return;
            }
        };
        let me = self.clone();
        let own = format!("own detection of {ips}");
        thread::spawn(move || me.learn(flows, &own, None));
        self.try_publish(ip, score as f64, &digest, &uri, samples.len());
    }

    /// One attempt to call chain.report(). On failure it is queued (outbox.json) for the retry loop instead of dropped.
    fn try_publish(&self, ip: Ip, score: f64, digest: &[u8], uri: &str, n_samples: usize) -> bool {
        let ips = ip_str(ip);
        match self.chain.report(&ips, ATTACK_DDOS, (score * 100.0) as u32, DEFENSE_BLOCK, digest, uri) {
            Ok(tx) => {
                {
                    let mut st = self.st.lock().unwrap();
                    st.outbox.remove(&ips);
                    st.stats.published += 1;
                    st.pubgate.succeeded();
                }
                self.save_outbox();
                let suffix = if n_samples > 0 { format!(" ({n_samples} attack samples attached)") } else { " (retried from queue)".into() };
                self.emit("chain_publish", format!("published {ips} to Stellar{suffix}"), json!({"src_ip": ips, "tx": tx, "fee_stroops": self.chain.fees_stroops.load(std::sync::atomic::Ordering::Relaxed)}));
                true
            }
            Err(e) => {
                {
                    let mut st = self.st.lock().unwrap(); // allow a fresh detection to re-trigger immediately too
                    st.engine.unpublish(ip);
                    st.pubgate.failed(now());
                    st.outbox.insert(ips.clone(), OutboxItem { digest: stellar::hex(digest), uri: uri.into(), score });
                }
                self.save_outbox();
                self.emit("system", format!("publish failed for {ips}, queued for retry: {e}"), json!({}));
                false
            }
        }
    }

    fn save_outbox(&self) {
        let _ = fs::write(self.home.join("outbox.json"), serde_json::to_vec(&self.st.lock().unwrap().outbox).unwrap_or_default());
    }

    fn save_trust(&self) {
        let _ = fs::write(self.home.join("trust.json"), serde_json::to_vec(&self.st.lock().unwrap().trust).unwrap_or_default());
    }

    // ------------------------------------------------------------ learning

    /// True when the model has rested long enough since its last accepted update (`model.bin` mtime: survives restarts).
    fn cooled(&self) -> bool {
        let rested = fs::metadata(self.home.join("model.bin")).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        !rested.is_some_and(|e| e.as_secs_f64() < self.env.learn_cooldown)
    }

    fn save_buf(&self) {
        let v: Vec<Value> = self.learn_buf.lock().unwrap().iter().map(features_json).collect();
        let _ = fs::write(self.home.join("learn_buf.json"), serde_json::to_vec(&v).unwrap_or_default());
    }

    /// Timer: when the cooldown ends and enough samples are waiting, train on them now instead of waiting for the next detection.
    fn flush_batch(self: &Arc<Self>) {
        if self.learn_buf.lock().unwrap().len() < learn::MIN_ATTACKS || !self.cooled() {
            return;
        }
        let batch = std::mem::take(&mut *self.learn_buf.lock().unwrap());
        self.save_buf();
        let me = self.clone();
        thread::spawn(move || me.learn(batch, "batched detections", None));
    }

    fn anchor(&self) -> Vec<Features> {
        let mut st = self.st.lock().unwrap();
        st.anchor.get_or_insert_with(|| self.replay.families().iter().flat_map(|f| self.replay.first(true, Some(f), 10)).collect()).clone()
    }

    /// Fine-tune on attack samples, guarded against false positives; rolls back if it hurts. With `reporter`, the verdict feeds that peer's trust score:
    /// the only signal we have on whether shared samples were any good, so it is what reputation is built from.
    fn learn(&self, samples: Vec<Features>, source: &str, reporter: Option<&str>) {
        if samples.is_empty() {
            return;
        }
        if !self.cooled() {
            {
                let mut buf = self.learn_buf.lock().unwrap();
                buf.extend(samples);
                let over = buf.len().saturating_sub(BATCH_MAX);
                buf.drain(..over); // keep the newest
            }
            self.save_buf();
            return;
        }
        let (samples, source, reporter) = {
            let mut buf = self.learn_buf.lock().unwrap();
            if buf.is_empty() { (samples, source.to_string(), reporter) } else {
                buf.extend(samples);
                (std::mem::take(&mut *buf), format!("{source} + earlier batched detections"), None) // a mixed batch has no single peer to credit
            }
        };
        self.save_buf();
        let source = source.as_str();
        let anchor = self.anchor();
        let (det, baseline, mut pool) = {
            let st = self.st.lock().unwrap();
            let pool: Vec<Features> = st.engine.benign_pool.iter().copied().collect();
            (st.detector.clone(), st.detector.baseline_fpr, pool)
        };
        {
            // The node's own pool only holds flows the model already called benign, so a false positive it already makes never shows up in it.
            // Always mix in reference benign flows (and top up to 800 on a cold start) so the false-positive guard measures on flows the model did not pick.
            let mut st = self.st.lock().unwrap();
            let need = 800usize.saturating_sub(pool.len()).max(300);
            pool.extend(self.replay.flows(false, need, None, &mut st.rng).into_iter().map(|(f, _)| f));
        }
        let guard = self.learn_lock.lock().unwrap();
        let (r, net) = learn::finetune(&det, baseline, &samples, &pool, &anchor);
        drop(guard);
        if let (true, Some(net)) = (r.accepted, net) {
            let version = {
                let mut st = self.st.lock().unwrap();
                st.detector.baseline_fpr.get_or_insert(r.before.benign_fpr);
                st.detector.net = net;
                st.detector.version += 1;
                st.stats.model_updates += 1;
                let _ = fs::write(self.home.join("model.bin"), st.detector.net.to_bytes());
                st.detector.version
            };
            let (b, a) = (r.before, r.after);
            self.emit(
                "model_update",
                format!("model v{version} learned from {source}: attack recall {:.0}% -> {:.0}%, false positives {:.1}% -> {:.1}%", b.attack_recall * 100.0, a.attack_recall * 100.0, b.benign_fpr * 100.0, a.benign_fpr * 100.0),
                json!({"version": version, "samples": r.samples, "before": {"attack_recall": b.attack_recall, "benign_fpr": b.benign_fpr}, "after": {"attack_recall": a.attack_recall, "benign_fpr": a.benign_fpr}}),
            );
            if let Some(rep) = reporter {
                *self.st.lock().unwrap().trust.entry(rep.into()).or_insert(0) += 1;
                self.save_trust();
            }
            if self.st.lock().unwrap().settings.share_threats {
                if let Err(e) = self.submit_model(r.samples as u32) {
                    eprintln!("{} cloudboot failed to submit model update to chain: {e}", log_time());
                }
            }
        } else if r.reason == "no improvement" || r.reason == "not enough data" {
            eprintln!(
                "{} cloudboot learn: {source}: {} ({} samples; attack recall {:.0}%, false positives {:.1}%)",
                log_time(), r.reason, r.samples, r.before.attack_recall * 100.0, r.before.benign_fpr * 100.0
            );
        } else {
            self.emit("model_update", format!("model update from {source} rejected: {}", r.reason), json!({"rejected": true}));
            if let Some(rep) = reporter {
                *self.st.lock().unwrap().trust.entry(rep.into()).or_insert(0) -= 1;
                self.save_trust();
            }
        }
    }

    /// Publish our model once per FL round, not once per fine-tune.
    fn submit_model(&self, samples: u32) -> Res<()> {
        let round = self.chain.get_round()?;
        let data = {
            let st = self.st.lock().unwrap();
            if st.submitted_round == round as i64 {
                return Ok(());
            }
            st.detector.net.to_bytes()
        };
        let uri = self.backend.upload(&data)?;
        self.chain.submit_model_update(round, &Sha256::digest(&data), &uri, samples)?;
        self.st.lock().unwrap().submitted_round = round as i64;
        eprintln!("{} cloudboot submitted model to chain for round {round}", log_time());
        Ok(())
    }

    /// Adopt the admin-signed global model, if there is one.
    fn sync_global_model(&self) -> Res<()> {
        let Some(current) = self.chain.get_current_model()? else { return Ok(()) };
        if !verify_model_update(&current, self.chain.get_admin()?.as_deref()) {
            eprintln!("{} cloudboot global model not signed by the contract admin, skipping sync", log_time());
            return Ok(());
        }
        let net = Mlp::from_bytes(&self.backend.fetch(&current.model_uri, &current.model_hash, MODEL_MAX_BYTES)?, N_IN)?;
        let mut st = self.st.lock().unwrap();
        fs::write(self.home.join("model.bin"), net.to_bytes())?;
        st.detector.net = net;
        st.detector.version = current.round as u64 + 1;
        eprintln!("{} cloudboot synced global model round {} from chain", log_time(), current.round);
        Ok(())
    }

    fn learn_from_peer(&self, t: &Threat) {
        let samples = self.backend.fetch(&t.payload_uri, &t.payload_hash, PAYLOAD_MAX_BYTES).and_then(|b| {
            let v: Value = serde_json::from_slice(&b)?;
            Ok(v["samples"].as_array().map(|a| a.iter().take(50).filter_map(features_from).collect::<Vec<_>>()).unwrap_or_default())
        });
        match samples {
            Ok(s) => self.learn(s, &format!("peer report on {}", t.indicator), Some(&t.first_reporter)),
            Err(e) => self.emit("system", format!("could not verify/fetch payload for {}: {e}", t.indicator), json!({})),
        }
    }

    fn apply_peer(self: &Arc<Self>, t: &Threat) {
        let Some(ip) = parse_ip(&t.indicator) else { return };
        let (min_confirms, min_severity, n) = {
            let st = self.st.lock().unwrap();
            let n = t.reporters.iter().filter(|a| st.trust.get(*a).copied().unwrap_or(0) > st.settings.trust_ban).count(); // banned reporters do not confirm
            if st.learned.contains_key(&t.indicator) || self.defense.lock().unwrap().active.contains_key(&t.indicator) {
                return;
            }
            (st.settings.min_confirms, st.settings.min_severity, n)
        };
        {
            let mut st = self.st.lock().unwrap();
            if t.severity < min_severity || st.engine.allow.contains(ip) {
                st.stats.skipped += 1;
                return;
            }
            if n < min_confirms {
                st.pending.insert(t.indicator.clone(), t.clone());
                return;
            }
            st.pending.remove(&t.indicator);
        }
        if self.request_block(ip, t.severity as f64 / 100.0, "ddos", "chain", "peer", &format!("{n} peer report(s)")) {
            {
                let mut st = self.st.lock().unwrap();
                st.learned.insert(t.indicator.clone(), t.clone());
                st.engine.mark_learned(ip);
                st.stats.learned += 1;
            }
            self.emit("peer_threat", format!("learned {} from chain ({n} peer report(s)), blocked ({})", t.indicator, self.mode()), json!({"src_ip": t.indicator, "reporters": n, "severity": t.severity}));
            let (me, t) = (self.clone(), t.clone());
            thread::spawn(move || me.learn_from_peer(&t));
        }
    }

    // ------------------------------------------------------------ loops

    /// A chain read may touch only so many ledger entries (400). When it is over, halve the page size and say so; the next poll retries smaller.
    /// The size stays small afterwards: growing it again would just hit the limit again.
    fn list_paged(&self, start: u32, limit: u32) -> Res<Vec<Threat>> {
        let mut out = Vec::new();
        let mut at = start;
        let end = start + limit;
        while at < end {
            let n = self.chain_page.load(std::sync::atomic::Ordering::Relaxed).min(end - at);
            match self.chain.list(at, n) {
                Ok(v) => { out.extend(v); at += n; }
                Err(e) if e.to_string().contains("more than 400 ledger entries") && n > 1 => {
                    self.chain_page.store(n / 2, std::sync::atomic::Ordering::Relaxed);
                    eprintln!("{} cloudboot subscriber: chain read of {n} records is too large, using pages of {}", log_time(), n / 2);
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn subscriber(self: &Arc<Self>) {
        loop {
            let r: Res<()> = (|| {
                if !self.st.lock().unwrap().settings.share_threats {
                    return Ok(());
                }
                let total = self.chain.count()?;
                let cursor = self.st.lock().unwrap().cursor;
                let page = self.chain_page.load(std::sync::atomic::Ordering::Relaxed);
                if total > cursor {
                    for t in self.list_paged(cursor as u32, page)? {
                        if t.reporters.len() == 1 && t.reporters[0] == self.chain.address {
                            continue; // our own report
                        }
                        self.apply_peer(&t);
                    }
                    self.st.lock().unwrap().cursor = total.min(cursor + page as u64);
                }
                if !self.st.lock().unwrap().pending.is_empty() {
                    // confirmations arrive on existing records
                    for t in self.list_paged(0, total.min(200) as u32)? {
                        if self.st.lock().unwrap().pending.contains_key(&t.indicator) {
                            self.apply_peer(&t);
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = r {
                eprintln!("{} cloudboot subscriber: {e}", log_time());
            }
            thread::sleep(Duration::from_secs_f64(self.env.poll));
        }
    }

    fn reaper(self: &Arc<Self>) {
        loop {
            let due: Vec<String> = {
                let t = now();
                self.st.lock().unwrap().expiry.iter().filter(|(_, &e)| e <= t).map(|(k, _)| k.clone()).collect()
            };
            for ips in due {
                self.unblock_target(&ips);
                {
                    let mut st = self.st.lock().unwrap();
                    let t = now();
                    st.offences.retain(|_, (_, at)| t - *at < OFFENCE_MEMORY);
                    let n = st.offences.get(&ips).map_or(0, |(n, _)| *n);
                    st.offences.insert(ips.clone(), (n + 1, t));
                }
                self.emit("mitigation", format!("block on {ips} expired"), json!({"src_ip": ips, "mitigation": "unblock"}));
            }
            {
                // a proposal nobody answered for an hour is forgotten, so a later detection can propose again
                let t = now();
                let mut st = self.st.lock().unwrap();
                let lapsed: Vec<String> = st.ctl.proposed.iter().filter(|(_, &u)| u <= t).map(|(k, _)| k.clone()).collect();
                for k in lapsed {
                    st.ctl.proposed.remove(&k);
                    if let Some(ip) = parse_ip(&k) {
                        if !self.defense.lock().unwrap().active.contains_key(&k) {
                            st.engine.unblock(ip);
                        }
                    }
                }
            }
            self.flush_batch();
            thread::sleep(Duration::from_secs(5));
        }
    }

    fn publish_retry(self: &Arc<Self>) {
        loop {
            thread::sleep(Duration::from_secs_f64(self.env.publish_retry));
            if !self.st.lock().unwrap().settings.share_threats {
                continue;
            }
            let items: Vec<(String, OutboxItem)> = self.st.lock().unwrap().outbox.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            for (ips, o) in items {
                let Some(ip) = parse_ip(&ips) else { continue };
                if self.st.lock().unwrap().engine.is_published(ip) {
                    self.st.lock().unwrap().outbox.remove(&ips); // a later successful attempt already cleared it
                    continue;
                }
                if !self.st.lock().unwrap().pubgate.allow(now()) {
                    break; // paused or at the cap: the rest waits for the next round
                }
                if let Ok(d) = stellar::unhex(&o.digest) {
                    self.try_publish(ip, o.score, &d, &o.uri, 0);
                }
            }
        }
    }

    fn status(&self) -> Value {
        let (ram, cpu) = (mem_percent(), self.cpu_percent());
        let blocked = self.defense.lock().unwrap().active.len();
        let (label, ratelimits) = (self.mode(), self.defense.lock().unwrap().ratelimits);
        let st = self.st.lock().unwrap();
        let c = st.engine.counters;
        #[allow(unused_mut)]
        let mut v = json!({
            "agent_version": format!("{}-rust", updater::VERSION),
            "update": {"version": updater::VERSION, "mode": st.update.mode, "state": st.update.state, "last_error": st.update.last_error, "rolled_back": st.update.bad, "self_update": self.env.self_update},
            "mode": label,
            "control_mode": st.ctl.mode.as_str(), "kill": st.ctl.kill,
            "rules": {"managed": st.ctl.managed.len(), "ratelimits": ratelimits, "ruleset_seq": st.ctl.seq},
            "l7": {"lines": st.stats.l7_lines, "detections": st.stats.l7_hits, "by_rule": &st.stats.rule_hits},
            "uptime_sec": self.started.elapsed().as_secs(),
            "stats": {"flows": c.flows, "attacks": c.attacks, "published": st.stats.published, "learned": st.stats.learned, "skipped": st.stats.skipped, "model_updates": st.stats.model_updates, "ignored": c.ignored},
            "model": {"version": st.detector.version, "updates": st.stats.model_updates},
            "chain": {"connected": true, "cursor": st.cursor, "tx_count": self.chain.tx_count.load(std::sync::atomic::Ordering::Relaxed), "fees_stroops": self.chain.fees_stroops.load(std::sync::atomic::Ordering::Relaxed)},
            "cpu": cpu, "ram_percent": ram,
            "blocked_count": blocked, "pending_count": st.pending.len(), "outbox_count": st.outbox.len(),
        });
        drop(st);
        v["web"] = nginx::cached(&self.home);      // read-only: is nginx here, which domains does it serve, what did the last install do
        #[cfg(target_os = "linux")]
        if let Some(cap) = self.capture.lock().unwrap().as_ref() {
            let s = cap.stats();
            v["capture"] = json!({"packets": s.packets, "kernel_drops": s.kernel_drops, "flows_dropped": s.flows_dropped, "flows_rejected": s.flows_rejected, "active_flows": s.active_flows, "pending_flows": s.pending_flows});
        }
        v
    }

    fn cpu_percent(&self) -> f64 {
        let Some((busy, total)) = cpu_times() else { return 0.0 };
        let prev = self.cpu.lock().unwrap().replace((busy, total));
        match prev {
            Some((pb, pt)) if total > pt => (1000.0 * busy.saturating_sub(pb) as f64 / (total - pt) as f64).round() / 10.0,
            _ => 0.0, // the first sample has nothing to compare with
        }
    }

    fn telemetry_loop(self: &Arc<Self>) {
        loop {
            let batch: Vec<Value> = { let mut st = self.st.lock().unwrap(); let n = st.outgoing.len().min(TELEMETRY_BATCH); st.outgoing.drain(..n).collect() };
            if let Err(e) = self.backend.telemetry(&self.status(), &batch) {
                eprintln!("{} cloudboot telemetry: {e}", log_time());
                let m = e.to_string();
                let refused = m.starts_with("backend returned 4") && !m.contains(" 408 ") && !m.contains(" 429 "); // the backend will never accept this batch: retrying it forever blocks the status too
                if !refused {
                    let mut st = self.st.lock().unwrap();
                    for ev in batch.into_iter().rev() {
                        st.outgoing.push_front(ev);
                    }
                }
            }
            thread::sleep(Duration::from_secs_f64(self.env.telemetry));
        }
    }

    fn run_command(self: &Arc<Self>, c: &Value) {
        let (kind, p) = (c["kind"].as_str().unwrap_or(""), &c["params"]);
        match kind {
            "unblock" => {
                if let Some(ip) = p["ip"].as_str().and_then(parse_ip) {
                    self.unblock(ip);
                    self.emit("mitigation", format!("unblocked {} (dashboard)", ip_str(ip)), json!({"src_ip": ip_str(ip), "mitigation": "unblock"}));
                }
            }
            "update" => {
                if let Some(v) = p["version"].as_str() {
                    let (me, v) = (self.clone(), v.to_string());
                    thread::spawn(move || me.try_update(Some(&v))); // may restart the process: never on the config thread
                }
            }
            "nginx_apply" | "nginx_remove" => {
                let (key, domain) = (p["key"].as_str().unwrap_or(""), p["domain"].as_str().unwrap_or(""));
                let action = if kind == "nginx_apply" { "apply" } else { "remove" };
                match nginx::request(&self.home, action, key, domain) {
                    Ok(()) => self.emit("system", format!("nginx: {action} requested for {domain} (dashboard)"), json!({})),
                    Err(e) => self.emit("system", format!("nginx: {action} for {domain} refused: {e}"), json!({})),
                }
            }
            "simulate_attack" => {
                let families = self.replay.families();
                let family = p["family"].as_str().map(String::from).unwrap_or_else(|| families[self.st.lock().unwrap().rng.next_u64() as usize % families.len().max(1)].clone());
                if !families.contains(&family) {
                    return;
                }
                let n = p["flows"].as_u64().unwrap_or(5).clamp(1, 50) as usize;
                let (ip, flows) = {
                    let mut st = self.st.lock().unwrap();
                    let mut ip = [203, 0, 113, 2];
                    for _ in 0..100 {
                        // a test attacker neither this node nor the chain already knows, or nothing would be published
                        ip = [203, 0, 113, 2 + (st.rng.next_u64() % 249) as u8];
                        let s = ip_str(ip);
                        if !st.learned.contains_key(&s) && !st.pending.contains_key(&s) && !st.engine.is_published(ip) && !self.defense.lock().unwrap().active.contains_key(&s) {
                            break;
                        }
                    }
                    let flows = self.replay.flows(true, n, Some(&family), &mut st.rng);
                    (ip, flows)
                };
                for (f, fam) in flows {
                    self.handle_flow(ip, f, Some(fam), None);
                }
            }
            _ => {}
        }
    }

    fn config_loop(self: &Arc<Self>) {
        loop {
            match self.backend.config() {
                Ok(r) => {
                    self.apply_config(&r["config"]);
                    self.apply_ruleset(&r["ruleset"]);
                    for c in r["commands"].as_array().into_iter().flatten() {
                        if verify_command(c, &self.backend.rec.node_id, &self.backend.rec.platform_pubkey, now()) {
                            self.run_command(c); // signed by the platform key we pinned at enrollment, not expired
                        }
                        if let Some(id) = c["id"].as_str() {
                            let _ = self.backend.ack(id);
                        }
                    }
                }
                Err(e) => eprintln!("{} cloudboot config: {e}", log_time()),
            }
            thread::sleep(Duration::from_secs_f64(self.env.config));
        }
    }

    fn sensor_loop(self: &Arc<Self>) {
        match self.env.sensor.as_str() {
            "replay" => loop {
                // background benign traffic from real CIC flows
                let (ip, flow) = {
                    let mut st = self.st.lock().unwrap();
                    let ip = [198, 51, 100, 2 + (st.rng.next_u64() % 249) as u8];
                    (ip, self.replay.flows(false, 1, None, &mut st.rng).pop())
                };
                if let Some((f, _)) = flow {
                    self.handle_flow(ip, f, None, None);
                }
                thread::sleep(Duration::from_secs(1));
            },
            #[cfg(target_os = "linux")]
            "capture" => {
                match crate::sensor::Capture::start(crate::sensor::Options { iface: self.env.iface.clone(), max_flows: self.env.max_flows, max_pending: self.env.max_pending, ..Default::default() }) {
                    Ok(c) => *self.capture.lock().unwrap() = Some(c),
                    Err(e) => return eprintln!("{} cloudboot live capture unavailable ({e}); run as root or set SENSOR=replay", log_time()),
                }
                loop {
                    let batch = self.capture.lock().unwrap().as_ref().map(|c| c.drain(256)).unwrap_or_default();
                    if batch.is_empty() {
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    // flows from this machine, the LAN and public resolvers (incl. the agent's own backend traffic) are never acted on:
                    // skip them before scoring so they cost no CPU and raise no alerts
                    // the same flows also feed the scan rules (many ports, many unanswered connections from one source): no model involved
                    let cfg = self.l7.lock().unwrap().cfg.clone();
                    let mut scans = Vec::new();
                    let todo: Vec<(Ip, Features, Option<String>)> = {
                        let mut st = self.st.lock().unwrap();
                        let mut scan = self.scan.lock().unwrap();
                        let t = now();
                        batch
                            .into_iter()
                            .filter(|r| st.engine.should_score(r.key.src))
                            .map(|r| {
                                scans.extend(scan.observe(&cfg, &r.key, &r.features, t));
                                (r.key.src, r.features, None)
                            })
                            .collect()
                    };
                    for d in scans {
                        self.handle_detection(d);
                    }
                    if !todo.is_empty() {
                        for (item, o) in todo.iter().zip(self.decide(&todo, None)) {
                            self.act(item.0, o);
                        }
                    }
                }
            }
            other => eprintln!("{} cloudboot sensor '{other}': nothing is captured", log_time()),
        }
    }

    /// Keep the addresses of the servers this node depends on (platform API, ledger endpoint) out of reach of its own detector: Cloudflare fronts both,
    /// and a node that blocks the replies of its own API goes offline. Addresses are collected for a day, since the provider rotates what it returns.
    fn pin_hosts(self: &Arc<Self>) {
        let mut seen: HashMap<Ip, f64> = HashMap::new();
        loop {
            let hosts: Vec<String> = [&self.backend.rec.backend_url, &self.backend.rec.rpc_url]
                .iter()
                .filter_map(|u| reqwest::Url::parse(u).ok().and_then(|u| u.host_str().map(String::from)))
                .collect();
            let t = now();
            for h in hosts {
                if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(h.as_str(), 443)) {
                    for a in addrs {
                        if let std::net::IpAddr::V4(v4) = a.ip() {
                            seen.insert(v4.octets(), t);
                        }
                    }
                }
            }
            seen.retain(|_, at| t - *at < 86_400.0);
            let list: Vec<Ip> = seen.keys().copied().collect();
            self.st.lock().unwrap().engine.allow.set_pinned(&list);
            thread::sleep(Duration::from_secs(600));
        }
    }

    /// Start every loop and wait forever.
    pub fn run(self: Arc<Self>) {
        type LoopFn = fn(&Arc<Agent>);
        let loops: [(&str, LoopFn); 9] = [
            ("subscriber", Agent::subscriber),
            ("reaper", Agent::reaper),
            ("sensor", Agent::sensor_loop),
            ("publish-retry", Agent::publish_retry),
            ("telemetry", Agent::telemetry_loop),
            ("config", Agent::config_loop),
            ("logwatch", Agent::logwatch_loop),
            ("update", Agent::update_loop),
            ("pin-hosts", Agent::pin_hosts),
        ];
        let handles: Vec<_> = loops.into_iter().map(|(n, f)| {
            let me = self.clone();
            thread::Builder::new().name(n.into()).spawn(move || f(&me)).expect("spawn")
        }).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Allowlist {
    /// This machine's own addresses on Linux; the built-in ranges elsewhere.
    pub fn detect_or_default() -> Allowlist {
        #[cfg(target_os = "linux")]
        {
            Allowlist::detect()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Allowlist::default()
        }
    }
}

fn cpu_times() -> Option<(u64, u64)> {
    let s = fs::read_to_string("/proc/stat").ok()?;
    let v: Vec<u64> = s.lines().next()?.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().take(8).sum();
    Some((total - v.get(3).copied().unwrap_or(0) - v.get(4).copied().unwrap_or(0), total)) // not idle, not iowait
}

fn mem_percent() -> f64 {
    let Ok(s) = fs::read_to_string("/proc/meminfo") else { return 0.0 };
    let get = |k: &str| s.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<f64>().ok());
    match (get("MemTotal:"), get("MemAvailable:")) {
        (Some(t), Some(a)) if t > 0.0 => ((t - a) / t * 1000.0).round() / 10.0,
        _ => 0.0,
    }
}

/// `enroll`: exchange the one-time token for this node's wallet and API key.
pub fn enroll(backend: &str, token: &str, name: &str, home: &Path) -> Res<Enrollment> {
    backend::enroll(backend, token, name, home)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishing_is_capped_and_pauses_longer_after_each_failure() {
        let mut g = PublishGate::default();
        assert!((0..PUBLISH_PER_MIN).all(|_| g.allow(100.0)));
        assert!(!g.allow(100.5), "over the per-minute cap");
        assert!(g.allow(161.0), "a minute later the slots are free again");
        let mut g = PublishGate::default();
        g.failed(0.0);
        assert!(!g.allow(29.0) && g.allow(30.5), "first pause is 30 s");
        g.failed(40.0);
        assert!(!g.allow(99.0) && g.allow(101.0), "second pause is 60 s");
        for _ in 0..10 { g.failed(200.0); }
        assert!(!g.allow(200.0 + PUBLISH_PAUSE_MAX - 1.0) && g.allow(200.0 + PUBLISH_PAUSE_MAX + 1.0), "pause is capped at 10 minutes");
        g.succeeded();
        assert!(g.allow(201.0), "one success clears the pause");
    }

    #[test]
    fn repeat_offenders_are_blocked_longer_up_to_a_week() {
        assert_eq!(escalated_ttl(3600.0, 0), 3600.0);
        assert_eq!(escalated_ttl(3600.0, 1), 14_400.0);
        assert_eq!(escalated_ttl(3600.0, 2), 57_600.0);
        assert_eq!(escalated_ttl(3600.0, 3), 230_400.0);
        assert_eq!(escalated_ttl(3600.0, 4), BLOCK_TTL_CAP);
        assert_eq!(escalated_ttl(3600.0, u32::MAX), BLOCK_TTL_CAP);
        assert_eq!(escalated_ttl(900_000.0, 3), 900_000.0); // a base above the cap is the operator's choice: never shortened
    }
}
