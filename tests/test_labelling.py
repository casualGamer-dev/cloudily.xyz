"""ai/label_sources.py on synthetic logs and flows: each kind of evidence labels the right way, and an ordinary person is never called an attacker."""
import datetime as dt
import ipaddress
import sys
import tomllib
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ai import label_sources as L  # noqa: E402

CFG = tomllib.loads((ROOT / "ai" / "labels.toml").read_text())
REF = dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)
DAY = "2026-11-24"
T0 = REF.timestamp()
GOOD = [ipaddress.ip_network(n) for n in L.BUILTIN_GOOD] + [ipaddress.ip_network("173.245.48.0/20")]      # plus a Cloudflare-like proxy range
OWN = [ipaddress.ip_network("203.0.113.250/32")]


def flow(src, ts=T0, dport=443, fwd=6, bwd=5, bwdlen=900, score=0.0, direction="in", legacy=False):
    return {"file": "flows-t.csv", "ts_ms": np.nan if legacy else ts * 1000, "src": src, "dst": "203.0.113.250", "dport": dport, "dir": direction,
            "score": score, "Total Fwd Packets": fwd, "Total Backward Packets": bwd, "Bwd Packets Length Total": bwdlen}


def frame(rows):
    d = pd.DataFrame(rows)
    d["row"] = np.arange(len(d))
    d["day"] = np.where(d.ts_ms.notna(), pd.to_datetime(d.ts_ms, unit="ms", utc=True, errors="coerce").dt.strftime("%Y-%m-%d"), L.LEGACY)
    return d


def ssh(kind, ip, minute=0, user="root", invalid=False):
    stamp = f"Nov 24 11:{minute:02d}:00 host sshd[100]: "
    if kind == "fail":
        return stamp + f"Failed password for {'invalid user ' if invalid else ''}{user} from {ip} port 5000 ssh2\n"
    return stamp + f"Accepted publickey for {user} from {ip} port 5000 ssh2: RSA SHA256:x\n"


def web(ip, path="/", status=200, ua="Mozilla/5.0 (X11; Linux) Firefox/130", minute=0):
    return f'{ip} - - [24/Nov/2026:11:{minute:02d}:00 +0000] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"\n'


def run(flows, auth=(), webs=(), decisions=()):
    lab, rep = L.label(frame(flows), list(auth), list(webs), GOOD, OWN, list(decisions), CFG, REF)
    return lab, rep, {(r.src, r.day): r for r in rep.itertuples()}


def test_each_kind_of_evidence_gives_the_right_label():
    flows = [flow(ip) for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7")]
    auth = [ssh("fail", "198.51.100.1", m, invalid=True) for m in range(4)]                       # four guesses for unknown users
    auth += [ssh("fail", "198.51.100.2", 0), ssh("fail", "198.51.100.2", 1), ssh("fail", "198.51.100.2", 2), ssh("accept", "198.51.100.2", 3, user="alice")]   # three typos, then in
    webs = [web("198.51.100.3", "/", 200, "sqlmap/1.7"), web("198.51.100.4", "/", 200), web("198.51.100.4", "/about", 200)]                                        # scanner agent / a visitor
    webs += [web("198.51.100.5", p, 404) for p in ("/.env", "/.git/config", "/wp-login.php")]                                                                       # three probe paths
    webs += [web("198.51.100.6", "/a?x=../../etc/passwd", 404)]                                                                                                      # injection
    _, _, r = run(flows, auth, webs)
    assert r[("198.51.100.1", DAY)].label == "attack" and "unknown users" in r[("198.51.100.1", DAY)].evidence
    assert r[("198.51.100.2", DAY)].label != "attack", "an administrator with three typos who then logged in is not an attacker"
    assert r[("198.51.100.2", DAY)].label == "benign" and r[("198.51.100.2", DAY)].confidence == "high"
    assert r[("198.51.100.3", DAY)].label == "attack" and "scanner user agent" in r[("198.51.100.3", DAY)].evidence
    assert r[("198.51.100.4", DAY)].label == "benign" and "normal web requests" in r[("198.51.100.4", DAY)].evidence
    assert r[("198.51.100.5", DAY)].label == "attack" and "probe paths" in r[("198.51.100.5", DAY)].evidence
    assert r[("198.51.100.6", DAY)].label == "attack" and "injection" in r[("198.51.100.6", DAY)].evidence
    assert r[("198.51.100.7", DAY)].label == "benign" or r[("198.51.100.7", DAY)].label == "unknown"      # nothing but one answered flow: no evidence either way


def test_a_brute_force_that_got_in_is_still_an_attack():
    auth = [ssh("fail", "198.51.100.9", m % 60) for m in range(25)] + [ssh("accept", "198.51.100.9", 59)]
    _, _, r = run([flow("198.51.100.9")], auth)
    assert r[("198.51.100.9", DAY)].label == "attack", "25 failures before a success is a brute force, not typos"


def test_known_good_proxy_with_attack_lines_is_excluded_not_blamed():
    webs = [web("173.245.48.7", "/", 200, "sqlmap/1.7")]
    _, _, r = run([flow("173.245.48.7")], (), webs)
    assert r[("173.245.48.7", DAY)].label == "excluded" and "known-good" in r[("173.245.48.7", DAY)].evidence


def test_own_traffic_is_separated_and_scan_patterns_never_blame_known_good_or_own():
    flows = [flow("203.0.113.250", T0 + i, fwd=1, bwd=0, bwdlen=0, direction="out") for i in range(30)]       # this machine's own unanswered connections
    flows += [flow("10.0.0.5", T0 + i, fwd=1, bwd=0, bwdlen=0) for i in range(30)]                             # an internal address with the same pattern
    _, _, r = run(flows)
    assert r[("203.0.113.250", DAY)].label == "own"
    assert r[("10.0.0.5", DAY)].label == "benign", "known-good addresses make many unanswered connections: not evidence"


def test_bursts_in_a_minute_are_scans_but_the_same_flows_spread_out_are_not():
    burst = [flow("198.51.100.20", T0 + i, dport=22, fwd=1, bwd=0, bwdlen=0) for i in range(12)]                   # 12 unanswered in 12 seconds
    slow = [flow("198.51.100.21", T0 + i * 120, dport=22, fwd=1, bwd=0, bwdlen=0) for i in range(12)]              # 12 over 24 minutes
    ports = [flow("198.51.100.22", T0 + i, dport=1000 + i, fwd=2, bwd=1, bwdlen=0) for i in range(16)]             # 16 different ports in 16 seconds (answered with resets)
    _, _, r = run(burst + slow + ports)
    assert r[("198.51.100.20", DAY)].label == "attack" and "unanswered" in r[("198.51.100.20", DAY)].evidence
    assert r[("198.51.100.21", DAY)].label != "attack"
    assert r[("198.51.100.22", DAY)].label == "attack" and "destination ports" in r[("198.51.100.22", DAY)].evidence


def test_probes_of_commonly_scanned_ports_are_suspect_and_stay_out_of_both_sets():
    flows = [flow("198.51.100.30", T0 + i * 300, dport=3389, fwd=2, bwd=1, bwdlen=0) for i in range(3)]
    flows += [flow("198.51.100.31", T0, dport=23, fwd=2, bwd=1, bwdlen=0)]                                          # a single probe is not enough
    flows += [flow("198.51.100.32", T0 + i, dport=3389, fwd=8, bwd=6, bwdlen=4000) for i in range(3)]              # answers with data: a database client, not a probe
    _, _, r = run(flows)
    assert r[("198.51.100.30", DAY)].label == "suspect" and r[("198.51.100.30", DAY)].confidence == "low"
    assert r[("198.51.100.31", DAY)].label != "suspect"
    assert r[("198.51.100.32", DAY)].label != "suspect"


def test_human_decisions_beat_the_evidence_and_can_name_a_network_and_a_day():
    auth = [ssh("fail", "198.51.100.40", m, invalid=True) for m in range(5)]
    flows = [flow("198.51.100.40"), flow("198.51.100.41"), flow("198.51.100.42")]
    dec = [{"net": ipaddress.ip_network("198.51.100.40/32"), "label": "benign", "note": "my monitoring box", "day": ""},
           {"net": ipaddress.ip_network("198.51.100.41/32"), "label": "attack", "note": "seen in other logs", "day": DAY},
           {"net": ipaddress.ip_network("198.51.100.42/32"), "label": "attack", "note": "another day only", "day": "2026-01-01"}]
    _, _, r = run(flows, auth, decisions=dec)
    assert r[("198.51.100.40", DAY)].label == "benign" and "my monitoring box" in r[("198.51.100.40", DAY)].evidence
    assert r[("198.51.100.41", DAY)].label == "attack"
    assert r[("198.51.100.42", DAY)].label != "attack", "a decision for another day does not apply"


def test_labels_are_per_day_and_every_flow_gets_a_label():
    day2 = T0 + 86400
    flows = [flow("198.51.100.50", T0), flow("198.51.100.50", day2)]
    auth = [ssh("fail", "198.51.100.50", m, invalid=True) for m in range(4)]                                       # attack evidence on day one only
    lab, _, r = run(flows, auth)
    assert r[("198.51.100.50", DAY)].label == "attack" and r[("198.51.100.50", "2026-11-25")].label != "attack"
    assert len(lab) == 2 and list(lab.label) == ["attack", lab.label.iloc[1]] and lab.label.notna().all()


def test_recordings_without_timestamps_use_the_whole_recording_and_all_log_evidence():
    legacy = [flow("198.51.100.60", legacy=True, fwd=1, bwd=0, bwdlen=0) for _ in range(12)]                       # format 1: no time, only counts
    legacy += [flow("198.51.100.61", legacy=True)]
    auth = [ssh("fail", "198.51.100.61", m, invalid=True) for m in range(3)]
    _, _, r = run(legacy, auth)
    assert r[("198.51.100.60", L.LEGACY)].label == "attack" and "in the recording" in r[("198.51.100.60", L.LEGACY)].evidence
    assert r[("198.51.100.61", L.LEGACY)].label == "attack"


def test_log_time_parsing_infers_the_year_and_reads_iso_stamps():
    ref = dt.datetime(2027, 1, 2, tzinfo=dt.timezone.utc)
    dec = L.syslog_epoch("Dec 31 23:59:59 host sshd[1]: x", ref)
    assert dt.datetime.fromtimestamp(dec, dt.timezone.utc).year == 2026, "a December line read in January belongs to the previous year"
    assert dt.datetime.fromtimestamp(L.syslog_epoch("Jan 1 00:00:01 host sshd[1]: x", ref), dt.timezone.utc).year == 2027
    iso = L.syslog_epoch("2026-11-23T20:18:48.123456+00:00 host sshd[1]: x", ref)
    assert dt.datetime.fromtimestamp(iso, dt.timezone.utc).strftime("%Y-%m-%d %H:%M") == "2026-11-23 20:18"
    assert L.syslog_epoch("garbage", ref) is None


def test_deterministic_and_evidence_is_always_explained():
    flows = [flow("198.51.100.70"), flow("198.51.100.71")]
    auth = [ssh("fail", "198.51.100.70", m, invalid=True) for m in range(4)]
    a = run(flows, auth)[1]
    b = run(flows, auth)[1]
    assert a.equals(b)
    assert all(r.evidence for r in a.itertuples() if r.label in ("attack", "benign", "excluded", "suspect")), "no label without its evidence"
