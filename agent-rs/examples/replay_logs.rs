//! Replay a server's REAL logs through the detection rules and print every detection: `ip,rule,time,reason`.
//!
//!     cargo run --release --example replay_logs -- auth.txt nginx.txt  > detections.csv
//!
//! Files must be plain text in chronological order (decompress and concatenate rotated logs first). The log's own timestamps drive the rules'
//! windows, so a month of history replays in a second. A file whose lines contain `sshd[` is read as an SSH log, anything else as a combined web log.
//! Syslog timestamps have no year: set REPLAY_YEAR (default 2026).

use std::{env, fs, io::Write};

use cloudily_agent::logwatch::{parse_combined, parse_sshd, L7Config, L7Engine};

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn month(s: &str) -> Option<i64> {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == s).map(|i| i as i64 + 1)
}

fn hms(s: &str) -> Option<i64> {
    let mut p = s.split(':').map(|x| x.parse::<i64>().ok());
    Some(p.next()?? * 3600 + p.next()?? * 60 + p.next()??)
}

/// `Nov 22 00:04:33 host ...` (classic syslog) or `2026-11-22T00:04:33...` (ISO) -> epoch seconds.
fn syslog_time(line: &str, year: i64) -> Option<f64> {
    if line.len() > 19 && line.as_bytes()[4] == b'-' {
        let (d, t) = (&line[..10], &line[11..19]);
        let mut p = d.split('-').map(|x| x.parse::<i64>().ok());
        return Some(((days_from_civil(p.next()??, p.next()??, p.next()??) * 86400) + hms(t)?) as f64);
    }
    let mut it = line.split_whitespace();
    let (m, d, t) = (month(it.next()?)?, it.next()?.parse::<i64>().ok()?, it.next()?);
    Some((days_from_civil(year, m, d) * 86400 + hms(t)?) as f64)
}

/// `... [22/Nov/2026:00:04:33 +0000] ...` -> epoch seconds.
fn web_time(line: &str) -> Option<f64> {
    let t = line.split_once('[')?.1.split_once(']')?.0;
    let (date, rest) = t.split_once(':')?;
    let mut d = date.split('/');
    let (day, mon, year) = (d.next()?.parse::<i64>().ok()?, month(d.next()?)?, d.next()?.parse::<i64>().ok()?);
    Some((days_from_civil(year, mon, day) * 86400 + hms(rest.split_whitespace().next()?)?) as f64)
}

fn main() {
    let year: i64 = env::var("REPLAY_YEAR").ok().and_then(|y| y.parse().ok()).unwrap_or(2026);
    let mut engine = L7Engine::new(L7Config::default());
    let out = std::io::stdout();
    let mut out = out.lock();
    let (mut ssh_lines, mut web_lines) = (0u64, 0u64);
    for path in env::args().skip(1) {
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        for line in text.lines() {
            let found = if line.contains("sshd[") {
                match (parse_sshd(line), syslog_time(line, year)) {
                    (Some(ev), Some(t)) => {
                        ssh_lines += 1;
                        engine.observe_ssh(&ev, t).map(|d| (d, t))
                    }
                    _ => None,
                }
            } else {
                match (parse_combined(line), web_time(line)) {
                    (Some(l), Some(t)) => {
                        web_lines += 1;
                        engine.observe(&l, t).map(|d| (d, t))
                    }
                    _ => None,
                }
            };
            if let Some((d, t)) = found {
                let ip = d.ip;
                writeln!(out, "{}.{}.{}.{},{},{},{}", ip[0], ip[1], ip[2], ip[3], d.rule, t as u64, d.reason).unwrap();
            }
        }
    }
    eprintln!("replayed {ssh_lines} SSH events and {web_lines} web requests");
}
