//! Layer 7 detection from web server access logs (nginx and Apache "combined" format). The agent opens no port and sits in no request path:
//! it reads the log file the web server already writes, finds sources that behave like attackers, and hands them to the same gate as every other
//! block (so the node's mode, the allowlist, the dashboard's approval and the kill switch all apply).
//!
//! Rules, per source address and sliding window:
//! - `scanner-ua`   a known scanner's User-Agent (sqlmap, nikto, nuclei, ...)
//! - `injection`    SQL injection, XSS, path traversal or log4shell payloads in the request line, at least `inject_hits` times
//! - `scanner`      requests for at least `scan_paths` DIFFERENT well-known probe paths (/.env, /.git/, /phpmyadmin, ...)
//! - `bruteforce`   at least `login_fails` 401/403 answers on login-like paths
//! - `probing`      at least `bad_requests` 400/401/403/404 answers making up most of its requests
//! - `flood`        at least `rate_per_10s` requests in 10 seconds
//! - `ssh-bruteforce` (from the SSH daemon's own log, `auth.log` / `secure`) at least `ssh_fails` failed or invalid-user logins within 10 minutes,
//!                  or at least `ssh_fails_day` within 24 hours, or `ssh_fails_week` within 7 days (slow guessers spread their tries out);
//!                  a successful login resets the count (an administrator who mistypes twice is not an attacker)
//!
//! Behind a CDN or load balancer the log shows the proxy's address: configure the web server's real-IP module, or put the proxy's ranges on
//! the dashboard allowlist, or this would block the proxy. Only IPv4 sources are acted on (our firewall tables are IPv4).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::flowmeter::Ip;

#[derive(Clone, Debug)]
pub struct L7Config {
    pub enabled: bool,
    pub scan_paths: u32,
    pub bad_requests: u32,
    pub login_fails: u32,
    pub inject_hits: u32,
    pub rate_per_10s: u32,
    pub ssh_fails: u32,
    pub ssh_fails_day: u32,
    pub ssh_fails_week: u32,
    /// Flow rules (scan.rs): different destination ports, or unanswered connections, from one source within `window`.
    pub scan_ports: u32,
    pub scan_silent: u32,
    pub window: f64,
    /// Rules switched off from the dashboard (names as in `Detection::rule`): their detections are ignored, the others keep working.
    pub disabled: Vec<String>,
}

impl Default for L7Config {
    fn default() -> Self {
        L7Config { enabled: true, scan_paths: 3, bad_requests: 20, login_fails: 10, inject_hits: 2, rate_per_10s: 300, ssh_fails: 5, ssh_fails_day: 10, ssh_fails_week: 20, scan_ports: 15, scan_silent: 10, window: 60.0, disabled: Vec::new() }
    }
}

impl L7Config {
    /// Thresholds pushed from the dashboard (`config.l7`); unknown or out-of-range values keep the current setting.
    pub fn apply(&mut self, v: &serde_json::Value) {
        let n = |k: &str, cur: u32| v[k].as_u64().filter(|x| (1..=100_000).contains(x)).map_or(cur, |x| x as u32);
        self.enabled = v["enabled"].as_bool().unwrap_or(self.enabled);
        self.scan_paths = n("scan_paths", self.scan_paths);
        self.bad_requests = n("bad_requests", self.bad_requests);
        self.login_fails = n("login_fails", self.login_fails);
        self.inject_hits = n("inject_hits", self.inject_hits);
        self.rate_per_10s = n("rate_per_10s", self.rate_per_10s);
        self.ssh_fails = n("ssh_fails", self.ssh_fails);
        self.ssh_fails_day = n("ssh_fails_day", self.ssh_fails_day);
        self.ssh_fails_week = n("ssh_fails_week", self.ssh_fails_week);
        self.scan_ports = n("scan_ports", self.scan_ports);
        self.scan_silent = n("scan_silent", self.scan_silent);
        if let Some(a) = v["disabled"].as_array() {
            self.disabled = a.iter().filter_map(|x| x.as_str()).filter(|s| s.len() <= 32).take(32).map(String::from).collect();
        }
    }
}

pub struct Line {
    pub ip: Ip,
    pub path: String,
    pub status: u16,
    pub ua: String,
}

fn parse_ipv4(s: &str) -> Option<Ip> {
    let o: Vec<u8> = s.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u8>>>()?;
    (o.len() == 4).then(|| [o[0], o[1], o[2], o[3]])
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() && b.get(i + 1).zip(b.get(i + 2)).map_or(false, |(x, y)| x.is_ascii_hexdigit() && y.is_ascii_hexdigit()) => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'%'));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

/// `1.2.3.4 - - [time] "GET /path HTTP/1.1" 200 123 "referer" "user-agent"`. nginx escapes quotes inside fields, so splitting on `"` is safe.
pub fn parse_combined(line: &str) -> Option<Line> {
    let parts: Vec<&str> = line.split('"').collect();
    if parts.len() < 6 {
        return None;
    }
    let ip = parse_ipv4(parts[0].split_whitespace().next()?)?;
    let mut req = parts[1].split_whitespace();
    let (_method, path) = (req.next()?, req.next()?);
    let status: u16 = parts[2].split_whitespace().next()?.parse().ok()?;
    Some(Line { ip, path: percent_decode(path), status, ua: parts[5].to_lowercase() })
}

/// What the SSH daemon's log tells us about one address.
#[derive(Debug, PartialEq, Eq)]
pub enum SshEvent {
    /// ONE failed authentication attempt (sshd writes a `Failed ...` line per attempt) or a refused key exchange. The lines that merely accompany an attempt
    /// (`Invalid user ...`, `Connection closed by ... [preauth]`, `maximum authentication attempts exceeded`) are not counted: one guess would count three times.
    Failure(Ip),
    /// A successful login.
    Accepted(Ip),
}

/// One line of `auth.log` / `secure` (classic syslog or ISO timestamps: `... sshd[123]: message`) or of a log file sshd writes itself with `-E`
/// (just `message`, no prefix); only sshd messages about an IPv4 address count. A line from another program never matches: its message does not
/// start where an sshd message does.
pub fn parse_sshd(line: &str) -> Option<SshEvent> {
    let msg = match line.split_once("sshd[").and_then(|(_, r)| r.split_once("]: ")) {
        Some((_, m)) => m,
        None => line.strip_prefix("sshd: ").unwrap_or(line),
    };
    let ip_after = |m: &str, key: &str| m.split_once(key).and_then(|(_, r)| r.split_whitespace().next()).and_then(parse_ipv4);
    if msg.starts_with("Accepted ") {
        return ip_after(msg, " from ").map(SshEvent::Accepted);
    }
    if msg.starts_with("Failed ") {
        return ip_after(msg, " from ").map(SshEvent::Failure);
    }
    if let Some(rest) = msg.strip_prefix("Unable to negotiate with ") {
        return rest.split_whitespace().next().and_then(parse_ipv4).map(SshEvent::Failure);
    }
    None
}

const BAD_UA: &[&str] = &["sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wfuzz", "hydra", "acunetix", "havij", "w3af", "feroxbuster", "whatweb", "wpscan"];
const INJECTION: &[&str] = &[
    "union select", "union all select", "' or '1'='1", "\" or \"1\"=\"1", "or 1=1", "sleep(", "benchmark(", "information_schema", "load_file(", "../", "..\\", "/etc/passwd", "/proc/self",
    "<script", "javascript:", "onerror=", "onload=", "${jndi:", "base64_decode(", "eval(", "cmd.exe", "; cat ", "|| cat ", "`id`", "$(id)",
];
const PROBE_PATHS: &[&str] = &[
    "/.env", "/.git", "/.svn", "/.aws", "/.ssh", "/.htaccess", "/.htpasswd", "/.ds_store", "/wp-admin", "/wp-login.php", "/xmlrpc.php", "/wp-content/plugins", "/phpmyadmin", "/pma", "/adminer", "/admin.php",
    "/administrator", "/config.php", "/config.json", "/configuration.php", "/web.config", "/server-status", "/cgi-bin/", "/vendor/phpunit", "/actuator", "/console", "/manager/html", "/boaform", "/hnap1",
    "/solr/", "/jenkins", "/backup", "/db.sql", "/dump.sql", "/shell.php", "/c99.php", "/phpinfo.php", "/setup.php", "/install.php", "/owa/", "/remote/login",
];
const LOGIN_HINTS: &[&str] = &["login", "signin", "sign-in", "auth", "wp-login", "xmlrpc", "admin", "session", "token", "password"];

#[derive(Default)]
struct IpState {
    reqs: VecDeque<(f64, u16)>,
    inject: VecDeque<f64>,
    login_fails: VecDeque<f64>,
    ssh: VecDeque<f64>,
    probes: HashMap<String, f64>,
    fired_until: f64,
}

pub struct Detection {
    pub ip: Ip,
    pub rule: &'static str,
    pub reason: String,
}

pub struct L7Engine {
    pub cfg: L7Config,
    ips: HashMap<Ip, IpState>,
}

const MAX_IPS: usize = 50_000;
const REFIRE_AFTER: f64 = 600.0;
const SSH_WINDOW: f64 = 600.0; // a burst of password guesses: count failures over ten minutes
const SSH_DAY: f64 = 86_400.0; // slower guessers over a day
const SSH_WEEK: f64 = 604_800.0; // and patient ones (a few tries a day for weeks) over a week

impl L7Engine {
    pub fn new(cfg: L7Config) -> L7Engine {
        L7Engine { cfg, ips: HashMap::new() }
    }

    pub fn tracked(&self) -> usize {
        self.ips.len()
    }

    fn prune(&mut self, t: f64) {
        if self.ips.len() >= MAX_IPS {
            let w = SSH_WEEK.max(self.cfg.window);
            self.ips.retain(|_, s| s.reqs.back().map_or(false, |&(last, _)| t - last <= w) || s.ssh.back().map_or(false, |&last| t - last <= w));
            if self.ips.len() >= MAX_IPS {
                self.ips.clear(); // a spoofed-source flood cannot grow the table without limit
            }
        }
    }

    /// Feed one SSH daemon event at time `t`. Same contract as `observe`: one detection per source, then quiet for ten minutes.
    pub fn observe_ssh(&mut self, ev: &SshEvent, t: f64) -> Option<Detection> {
        if !self.cfg.enabled {
            return None;
        }
        self.prune(t);
        let (need_burst, need_day, need_week) = (self.cfg.ssh_fails as usize, self.cfg.ssh_fails_day as usize, self.cfg.ssh_fails_week as usize);
        let (ip, failed) = match ev {
            SshEvent::Failure(ip) => (*ip, true),
            SshEvent::Accepted(ip) => (*ip, false),
        };
        let s = self.ips.entry(ip).or_default();
        if !failed {
            s.ssh.clear(); // a successful login: whoever it is, the earlier failures were typos
            return None;
        }
        s.ssh.push_back(t);
        if s.ssh.len() > 600 {
            s.ssh.pop_front();
        }
        while s.ssh.front().map_or(false, |&x| t - x > SSH_WEEK) {
            s.ssh.pop_front();
        }
        let burst = s.ssh.iter().rev().take_while(|&&x| t - x <= SSH_WINDOW).count();
        let day = s.ssh.iter().rev().take_while(|&&x| t - x <= SSH_DAY).count();
        let week = s.ssh.len();
        if t < s.fired_until || (burst < need_burst && day < need_day && week < need_week) {
            return None;
        }
        s.fired_until = t + REFIRE_AFTER;
        let reason = if burst >= need_burst {
            format!("{burst} failed SSH logins in {} minutes", SSH_WINDOW as u32 / 60)
        } else if day >= need_day {
            format!("{day} failed SSH logins in 24 hours")
        } else {
            format!("{week} failed SSH logins in 7 days")
        };
        Some(Detection { ip, rule: "ssh-bruteforce", reason })
    }

    /// Feed one log line at time `t` (seconds). Returns a detection the first time a source trips a rule, then stays quiet about it for ten minutes.
    pub fn observe(&mut self, l: &Line, t: f64) -> Option<Detection> {
        if !self.cfg.enabled {
            return None;
        }
        self.prune(t);
        let c = self.cfg.clone();
        let s = self.ips.entry(l.ip).or_default();
        s.reqs.push_back((t, l.status));
        if s.reqs.len() > 2000 {
            s.reqs.pop_front();
        }
        while s.reqs.front().map_or(false, |&(ts, _)| t - ts > c.window) {
            s.reqs.pop_front();
        }
        if t < s.fired_until {
            return None;
        }
        let fire = |rule: &'static str, reason: String, s: &mut IpState| {
            s.fired_until = t + REFIRE_AFTER;
            Some(Detection { ip: l.ip, rule, reason })
        };
        if let Some(b) = BAD_UA.iter().find(|b| l.ua.contains(*b)) {
            return fire("scanner-ua", format!("scanner user agent ({b})"), s);
        }
        if let Some(p) = INJECTION.iter().find(|p| l.path.contains(*p)) {
            s.inject.push_back(t);
            while s.inject.front().map_or(false, |&x| t - x > c.window) {
                s.inject.pop_front();
            }
            if s.inject.len() as u32 >= c.inject_hits {
                return fire("injection", format!("{} injection-style requests (e.g. {p:?})", s.inject.len()), s);
            }
        }
        if PROBE_PATHS.iter().any(|p| l.path.starts_with(p)) {
            s.probes.retain(|_, &mut x| t - x <= c.window);
            if s.probes.len() < 50 {
                s.probes.insert(l.path.split('?').next().unwrap_or("").to_string(), t);
            }
            if s.probes.len() as u32 >= c.scan_paths {
                return fire("scanner", format!("{} different probe paths", s.probes.len()), s);
            }
        }
        if matches!(l.status, 401 | 403) && LOGIN_HINTS.iter().any(|h| l.path.contains(h)) {
            s.login_fails.push_back(t);
            while s.login_fails.front().map_or(false, |&x| t - x > c.window) {
                s.login_fails.pop_front();
            }
            if s.login_fails.len() as u32 >= c.login_fails {
                return fire("bruteforce", format!("{} failed logins in {} s", s.login_fails.len(), c.window as u32), s);
            }
        }
        let bad = s.reqs.iter().filter(|(_, st)| matches!(st, 400 | 401 | 403 | 404)).count() as u32;
        if bad >= c.bad_requests && bad as f64 >= 0.7 * s.reqs.len() as f64 {
            return fire("probing", format!("{bad} of {} requests were 400/401/403/404", s.reqs.len()), s);
        }
        let recent = s.reqs.iter().rev().take_while(|(ts, _)| t - ts <= 10.0).count() as u32;
        if recent >= c.rate_per_10s {
            return fire("flood", format!("{recent} requests in 10 s"), s);
        }
        None
    }
}

/// Follows a log file like `tail -F`: starts at the end (history is not judged), notices rotation and truncation, never reads a line longer than 8 KB.
pub struct Tail {
    path: PathBuf,
    file: Option<File>,
    pos: u64,
    ino: u64,
    pending: Vec<u8>,
}

impl Tail {
    pub fn new(path: &Path) -> Tail {
        let mut t = Tail { path: path.into(), file: None, pos: 0, ino: 0, pending: Vec::new() };
        t.open(true);
        t
    }

    fn open(&mut self, from_end: bool) {
        self.file = File::open(&self.path).ok();
        if let Some(f) = self.file.as_mut() {
            self.ino = inode(&self.path);
            self.pos = if from_end { f.seek(SeekFrom::End(0)).unwrap_or(0) } else { 0 };
        }
        self.pending.clear();
    }

    /// New complete lines since the last call.
    pub fn poll(&mut self) -> Vec<String> {
        if self.file.is_none() {
            self.open(false); // the file appeared after we started: read it from the beginning
        }
        let (len, ino) = match std::fs::metadata(&self.path) {
            Ok(m) => (m.len(), inode(&self.path)),
            Err(_) => return Vec::new(),
        };
        if ino != self.ino || len < self.pos {
            self.open(false); // rotated or truncated
        }
        let Some(f) = self.file.as_mut() else { return Vec::new() };
        let _ = f.seek(SeekFrom::Start(self.pos));
        let mut buf = Vec::new();
        let _ = f.take(4 << 20).read_to_end(&mut buf);
        self.pos += buf.len() as u64;
        self.pending.extend_from_slice(&buf);
        let mut lines = Vec::new();
        while let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=i).collect();
            if line.len() <= 8192 {
                lines.push(String::from_utf8_lossy(&line[..line.len() - 1]).into_owned());
            }
        }
        if self.pending.len() > 8192 {
            self.pending.clear(); // a runaway line without a newline
        }
        lines
    }
}

#[cfg(unix)]
fn inode(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).map_or(0, |m| m.ino())
}

#[cfg(not(unix))]
fn inode(_: &Path) -> u64 {
    0
}

/// Paths from `CLOUDILY_LOGS` (comma separated).
pub fn paths_from_env() -> Vec<PathBuf> {
    std::env::var("CLOUDILY_LOGS").unwrap_or_default().split(',').map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn line(ip: &str, path: &str, status: u16, ua: &str) -> String {
        format!("{ip} - - [10/Oct/2026:13:55:36 +0000] \"GET {path} HTTP/1.1\" {status} 512 \"-\" \"{ua}\"")
    }
    fn feed(e: &mut L7Engine, ip: &str, path: &str, status: u16, ua: &str, t: f64) -> Option<&'static str> {
        e.observe(&parse_combined(&line(ip, path, status, ua)).unwrap(), t).map(|d| d.rule)
    }

    #[test]
    fn parses_nginx_and_apache_combined_lines() {
        let l = parse_combined("203.0.113.9 - bob [10/Oct/2026:13:55:36 +0000] \"GET /a%20b?q=%27+OR+1%3D1 HTTP/1.1\" 404 12 \"http://x\" \"Mozilla/5.0 (X11)\"").unwrap();
        assert_eq!((l.ip, l.status, l.path.as_str(), l.ua.as_str()), ([203, 0, 113, 9], 404, "/a b?q=' or 1=1", "mozilla/5.0 (x11)"));
        assert!(parse_combined("::1 - - [x] \"GET / HTTP/1.1\" 200 1 \"-\" \"ua\"").is_none(), "IPv6 sources are not acted on");
        assert!(parse_combined("garbage").is_none() && parse_combined("").is_none());
        assert!(parse_combined("1.2.3.4 - - [x] \"BAD\" 200 1 \"-\" \"ua\"").is_none());
    }

    #[test]
    fn each_rule_fires_on_its_pattern_and_normal_traffic_does_not() {
        let mut e = L7Engine::new(L7Config::default());
        assert_eq!(feed(&mut e, "198.51.100.1", "/", 200, "sqlmap/1.7", 0.0), Some("scanner-ua"));
        // injection needs two hits
        assert_eq!(feed(&mut e, "198.51.100.2", "/p?id=1%20UNION%20SELECT%20password", 200, "curl", 0.0), None);
        assert_eq!(feed(&mut e, "198.51.100.2", "/x/../../etc/passwd", 404, "curl", 1.0), Some("injection"));
        // three different probe paths; the same one repeated does not count
        assert_eq!(feed(&mut e, "198.51.100.3", "/.env", 404, "x", 0.0), None);
        assert_eq!(feed(&mut e, "198.51.100.3", "/.env", 404, "x", 1.0), None);
        assert_eq!(feed(&mut e, "198.51.100.3", "/.git/config", 404, "x", 2.0), None);
        assert_eq!(feed(&mut e, "198.51.100.3", "/phpmyadmin/", 404, "x", 3.0), Some("scanner"));
        // brute force: ten 401s on a login path
        let r: Vec<_> = (0..10).map(|i| feed(&mut e, "198.51.100.4", "/api/login", 401, "x", i as f64)).collect();
        assert_eq!(r.iter().filter(|x| x.is_some()).count(), 1);
        assert_eq!(r[9], Some("bruteforce"));
        // 404 probing of random paths
        let r: Vec<_> = (0..20).map(|i| feed(&mut e, "198.51.100.5", &format!("/r{i}"), 404, "x", i as f64 * 0.5)).collect();
        assert_eq!(r[19], Some("probing"));
        // flood
        let mut fired = None;
        for i in 0..300 {
            fired = fired.or(feed(&mut e, "198.51.100.6", "/", 200, "x", i as f64 * 0.01));
        }
        assert_eq!(fired, Some("flood"));
        // forbidden-path scanning: every answer is 403 on non-login paths
        let r: Vec<_> = (0..20).map(|i| feed(&mut e, "198.51.100.8", &format!("/private/d{i}"), 403, "curl", i as f64)).collect();
        assert_eq!(r[19], Some("probing"));
        // a browsing user: pages, assets, a couple of 404s, one bad password
        let mut e = L7Engine::new(L7Config::default());
        let mut any = None;
        for i in 0..200 {
            let (p, s) = match i % 10 { 0 => ("/missing.png", 404), 1 => ("/login", 401), _ => ("/index.html", 200) };
            any = any.or(feed(&mut e, "192.0.2.50", p, s, "Mozilla/5.0 Firefox", i as f64 * 0.7));
        }
        assert_eq!(any, None);
    }

    #[test]
    fn a_source_is_reported_once_then_quiet_and_old_hits_expire() {
        let mut e = L7Engine::new(L7Config::default());
        let r: Vec<_> = (0..5).map(|i| feed(&mut e, "198.51.100.7", "/", 200, "nikto", i as f64)).collect();
        assert_eq!(r, [Some("scanner-ua"), None, None, None, None]);
        assert_eq!(feed(&mut e, "198.51.100.7", "/", 200, "nikto", 700.0), Some("scanner-ua"), "reported again after ten minutes");
        // injection hits 100 s apart are never two inside a 60 s window
        let mut e = L7Engine::new(L7Config::default());
        assert!((0..6).all(|i| feed(&mut e, "198.51.100.8", "/a?x=../../etc/passwd", 200, "x", i as f64 * 100.0).is_none()));
        let mut off = L7Engine::new(L7Config { enabled: false, ..Default::default() });
        assert_eq!(feed(&mut off, "198.51.100.9", "/", 200, "sqlmap", 0.0), None);
    }

    #[test]
    fn the_table_is_bounded() {
        let mut e = L7Engine::new(L7Config::default());
        for i in 0..(MAX_IPS as u32 + 3000) {
            let b = i.to_be_bytes();
            e.observe(&Line { ip: [203, b[1], b[2], b[3]], path: "/".into(), status: 200, ua: "x".into() }, 0.0);
        }
        assert!(e.tracked() <= MAX_IPS);
    }

    #[test]
    fn config_from_the_dashboard_is_range_checked() {
        let mut c = L7Config::default();
        c.apply(&serde_json::json!({"scan_paths": 5, "bad_requests": 0, "login_fails": 999999999, "enabled": false}));
        assert_eq!((c.scan_paths, c.bad_requests, c.login_fails, c.enabled), (5, 20, 10, false), "bad values keep the current setting");
    }

    /// Only the ten-minute rule (the day and week rules switched off), to test it on its own.
    fn burst_only() -> L7Config {
        L7Config { ssh_fails_day: 100_000, ssh_fails_week: 100_000, ..Default::default() }
    }

    #[test]
    fn parses_real_sshd_lines_from_auth_log() {
        let f = |ip: [u8; 4]| Some(SshEvent::Failure(ip));
        // lines copied from a real server's auth.log (classic syslog timestamps)
        assert_eq!(parse_sshd("Nov 22 00:04:33 instance-1 sshd[19612]: Failed none for invalid user probe from 193.46.255.86 port 57842 ssh2"), f([193, 46, 255, 86]));
        assert_eq!(parse_sshd("Nov 22 00:05:50 instance-1 sshd[24682]: Failed password for root from 92.118.39.63 port 52908 ssh2"), f([92, 118, 39, 63]));
        assert_eq!(parse_sshd("Nov 22 00:07:00 instance-1 sshd[1]: Unable to negotiate with 1.2.3.4 port 5: no matching key exchange method found."), f([1, 2, 3, 4]));
        assert_eq!(parse_sshd("Nov 23 20:18:48 instance-1 sshd[85138]: Accepted publickey for ubuntu from 203.0.113.5 port 55555 ssh2: RSA SHA256:abc"), Some(SshEvent::Accepted([203, 0, 113, 5])));
        // a log file sshd writes itself (-E) has no prefix at all
        assert_eq!(parse_sshd("Failed password for invalid user admin from 198.18.9.5 port 41234 ssh2"), f([198, 18, 9, 5]));
        assert_eq!(parse_sshd("Accepted password for alice from 198.18.9.6 port 40000 ssh2"), Some(SshEvent::Accepted([198, 18, 9, 6])));
        assert_eq!(parse_sshd("Server listening on 0.0.0.0 port 22."), None);
        assert_eq!(parse_sshd("kex_exchange_identification: read: Connection reset by peer"), None);
        // newer systems write ISO timestamps
        assert_eq!(parse_sshd("2026-11-23T20:18:48.123456+00:00 host sshd[85138]: Failed password for invalid user admin from 80.94.92.234 port 34566 ssh2"), f([80, 94, 92, 234]));
        // not evidence: a bare connection that closed (banner grab, monitoring), PAM's duplicate of the failure, IPv6, other programs, daemon start-up
        for none in [
            // the lines that accompany an attempt are not attempts: one guess for an unknown user writes all three of these, and must count once
            "Nov 22 00:04:33 instance-1 sshd[19612]: Invalid user probe from 193.46.255.86 port 57842",
            "Nov 22 00:04:33 instance-1 sshd[19612]: Connection closed by invalid user probe 193.46.255.86 port 57842 [preauth]",
            "Nov 22 00:06:01 instance-1 sshd[24690]: Connection closed by authenticating user root 92.118.39.63 port 52908 [preauth]",
            "Nov 22 00:06:01 instance-1 sshd[24690]: maximum authentication attempts exceeded for invalid user a from 5.6.7.8 port 1 ssh2 [preauth]",
            "Connection closed by invalid user admin 198.18.9.5 port 41234 [preauth]",
            "Nov 22 00:02:40 instance-1 sshd[9653]: Connection closed by 92.118.39.63 port 50310 [preauth]",
            "Nov 22 00:05:48 instance-1 sshd[24682]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=92.118.39.63  user=root",
            "Nov 22 00:05:50 instance-1 sshd[24682]: Failed password for root from 2001:db8::1 port 22 ssh2",
            "Nov 22 00:05:50 instance-1 sudo: ubuntu : Failed password for root from 1.2.3.4",
            "Nov 22 00:00:01 instance-1 sshd[1]: Server listening on 0.0.0.0 port 22.",
            "",
        ] {
            assert_eq!(parse_sshd(none), None, "{none}");
        }
    }

    #[test]
    fn ssh_bruteforce_needs_enough_failures_within_ten_minutes_and_a_login_resets_it() {
        let fail = |ip: [u8; 4]| SshEvent::Failure(ip);
        let (a, b) = ([198, 51, 100, 1], [198, 51, 100, 2]);
        let mut e = L7Engine::new(burst_only()); // the ten-minute rule on its own: 5 failures
        let r: Vec<_> = (0..6).map(|i| e.observe_ssh(&fail(a), i as f64 * 10.0).map(|d| d.rule)).collect();
        assert_eq!(r, [None, None, None, None, Some("ssh-bruteforce"), None], "fires on the fifth, then stays quiet about that source");
        let again: Vec<_> = (0..5).map(|i| e.observe_ssh(&fail(a), 700.0 + i as f64).map(|d| d.rule)).collect();
        assert_eq!(again, [None, None, None, None, Some("ssh-bruteforce")], "after ten quiet minutes a NEW burst of five is reported again (one stray failure is not)");
        // slow guessing: failures 3 minutes apart never put five inside ten minutes
        let mut e = L7Engine::new(burst_only());
        assert!((0..8).all(|i| e.observe_ssh(&fail(b), i as f64 * 180.0).is_none()));
        // a person who mistypes four times and then gets in is not an attacker, however many times it repeats
        let mut e = L7Engine::new(L7Config::default());
        for round in 0..4 {
            let t0 = round as f64 * 100.0;
            assert!((0..4).all(|i| e.observe_ssh(&fail(a), t0 + i as f64).is_none()));
            assert!(e.observe_ssh(&SshEvent::Accepted(a), t0 + 5.0).is_none());
        }
        // sources are counted separately, the threshold comes from the dashboard, and a disabled engine says nothing
        let mut e = L7Engine::new(L7Config { ssh_fails: 2, ..Default::default() });
        assert!(e.observe_ssh(&fail(a), 0.0).is_none() && e.observe_ssh(&fail(b), 1.0).is_none());
        assert_eq!(e.observe_ssh(&fail(a), 2.0).map(|d| d.ip), Some(a));
        let mut off = L7Engine::new(L7Config { enabled: false, ..Default::default() });
        assert!((0..20).all(|i| off.observe_ssh(&fail(a), i as f64).is_none()));
        let mut c = L7Config::default();
        c.apply(&serde_json::json!({"ssh_fails": 9}));
        assert_eq!(c.ssh_fails, 9);
    }

    #[test]
    fn slow_ssh_guessers_are_caught_over_a_day_but_a_person_who_logs_in_is_not() {
        let fail = |ip: [u8; 4]| SshEvent::Failure(ip);
        let (a, b) = ([198, 51, 100, 1], [198, 51, 100, 2]);
        // one try every 2 hours: never five in ten minutes, but ten inside 24 hours is guessing
        let mut e = L7Engine::new(L7Config::default());
        let r: Vec<_> = (0..11).map(|i| e.observe_ssh(&fail(a), i as f64 * 7200.0)).collect();
        assert!(r[..9].iter().all(|d| d.is_none()));
        assert_eq!(r[9].as_ref().map(|d| d.reason.as_str()), Some("10 failed SSH logins in 24 hours"));
        assert!(r[10].is_some(), "a source still over the line is reported again after the ten-minute quiet period (the agent proposes each address once an hour)");
        // one try every 3 hours: never more than 8 in 24 hours, so the daily line is not crossed, but a source that keeps going reaches the weekly line
        let mut e = L7Engine::new(L7Config::default());
        let r: Vec<_> = (0..25).map(|i| e.observe_ssh(&fail(a), i as f64 * 10_800.0).map(|d| d.reason)).collect();
        assert!(r[..19].iter().all(|d| d.is_none()));
        assert_eq!(r[19].as_deref(), Some("20 failed SSH logins in 7 days"));
        // an administrator with three typos a day who logs in each time is never flagged
        let mut e = L7Engine::new(L7Config::default());
        for day in 0..30 {
            let t0 = day as f64 * 86_400.0;
            assert!((0..3).all(|i| e.observe_ssh(&fail(b), t0 + i as f64 * 60.0).is_none()));
            assert!(e.observe_ssh(&SshEvent::Accepted(b), t0 + 300.0).is_none());
        }
        let mut c = L7Config::default();
        c.apply(&serde_json::json!({"ssh_fails_day": 30}));
        assert_eq!(c.ssh_fails_day, 30);
    }

    #[test]
    fn patient_ssh_guessers_are_caught_over_a_week() {
        let fail = |ip: [u8; 4]| SshEvent::Failure(ip);
        let (a, b) = ([198, 51, 100, 1], [198, 51, 100, 2]);
        // four tries a day (never ten in 24 hours, never five in ten minutes) for a week: twenty inside seven days is still guessing
        let mut e = L7Engine::new(L7Config::default());
        let r: Vec<_> = (0..25).map(|i| e.observe_ssh(&fail(a), i as f64 * 21_600.0).map(|d| d.reason)).collect();
        assert!(r[..19].iter().all(|d| d.is_none()));
        assert_eq!(r[19].as_deref(), Some("20 failed SSH logins in 7 days"));
        // the same four tries a day with one success a day (a person, or an automation with the right key) never adds up
        let mut e = L7Engine::new(L7Config::default());
        for day in 0..40 {
            let t0 = day as f64 * 86_400.0;
            assert!((0..4).all(|i| e.observe_ssh(&fail(b), t0 + i as f64 * 21_600.0 / 4.0).is_none()));
            assert!(e.observe_ssh(&SshEvent::Accepted(b), t0 + 80_000.0).is_none());
        }
        let mut c = L7Config::default();
        c.apply(&serde_json::json!({"ssh_fails_week": 50}));
        assert_eq!(c.ssh_fails_week, 50);
    }

    #[test]
    fn the_tail_follows_appends_rotation_and_truncation_and_skips_history() {
        let dir = std::env::temp_dir().join(format!("cloudily-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("access.log");
        std::fs::write(&p, "old line 1\nold line 2\n").unwrap();
        let mut t = Tail::new(&p);
        assert!(t.poll().is_empty(), "history is not read");
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        write!(f, "new 1\nnew 2\npartial").unwrap();
        assert_eq!(t.poll(), ["new 1", "new 2"], "a partial line waits for its newline");
        writeln!(f, " done").unwrap();
        assert_eq!(t.poll(), ["partial done"]);
        std::fs::write(&p, "after truncate\n").unwrap(); // shorter than before: truncation
        assert_eq!(t.poll(), ["after truncate"]);
        #[cfg(unix)]
        {
            std::fs::rename(&p, dir.join("access.log.1")).unwrap(); // rotation: a new file at the same path
            std::fs::write(&p, "fresh 1\n").unwrap();
            assert_eq!(t.poll(), ["fresh 1"]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
