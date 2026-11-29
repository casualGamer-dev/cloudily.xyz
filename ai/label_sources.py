"""Label recorded flows from evidence OUTSIDE the model: the server's SSH and web logs, flow behavior, known-good ranges and human decisions.
Design and rationale: docs/LABELLING_PLAN.md. How to run and read the output: docs/LABELLING.md.

    python ai/label_sources.py [--flows data/vps/flows] [--logs data/vps/logs] [--out data/labels] [--config ai/labels.toml]

Per source address per UTC day: attack | suspect | benign | unknown | excluded | own, with the evidence that led to it and a confidence.
Recordings without timestamps (format 1) are labelled once per source over the whole recording, using all the log evidence for that address.
Inputs it reads (all git-ignored under data/): flow recordings, `auth.log*`/`secure*`, nginx/Apache access logs, `known_good*.txt` (one address or network per line),
`own.txt` (this machine's own addresses), `decisions.csv` (src,label,note[,day]: a human decision beats all evidence).
Outputs: labels.parquet (one row per flow), sources_report.csv (one row per source and day), summary.txt (counts, conflicts, the review list).
"""
import argparse
import datetime as dt
import glob
import gzip
import hashlib
import ipaddress
import re
import sys
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

VERSION = "1"
LEGACY = "legacy"

IP = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
SSH_FAIL = re.compile(r"(?:sshd\[\d+\]: )?Failed \S+ for (invalid user )?\S+ from " + IP)
SSH_OK = re.compile(r"(?:sshd\[\d+\]: )?Accepted \S+ for \S+ from " + IP)
NGINX = re.compile(r'^' + IP + r' \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) \S+ "[^"]*" "([^"]*)"')
SYSLOG = re.compile(r"^(\w{3})\s+(\d+) (\d+):(\d+):(\d+)")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
BAD_UA = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wfuzz", "hydra", "acunetix", "wpscan", "feroxbuster")
INJECTION = ("union select", "' or '1'='1", "../", "/etc/passwd", "/proc/self", "<script", "${jndi:", "sleep(", "base64_decode(", "eval(", "cmd.exe")
PROBES = ("/.env", "/.git", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/admin.php", "/config.php", "/cgi-bin/", "/vendor/phpunit", "/actuator", "/boaform", "/hnap1",
          "/shell.php", "/phpinfo.php", "/.aws", "/proc/self")
BUILTIN_GOOD = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")   # private, Tailscale, loopback, link-local (cloud metadata)
FEATURE_START = ("Flow Duration",)


# ---------------------------------------------------------------- reading
def open_text(path):
    return gzip.open(path, "rt", errors="replace") if str(path).endswith(".gz") else open(path, "rt", errors="replace")


def read_networks(paths):
    out = []
    for p in paths:
        for tok in Path(p).read_text().replace(",", " ").split():
            try:
                out.append(ipaddress.ip_network(tok.strip(), strict=False))
            except ValueError:
                pass
    return out


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets if n.version == a.version)


def load_flows(flows_dir):
    """All recordings in order, both formats. Adds `file`, `row` (the flow's identity) and `day` (UTC date, or 'legacy' for format 1)."""
    parts = []
    for f in sorted(glob.glob(str(Path(flows_dir) / "flows-*"))):
        d = pd.read_csv(f)
        d["file"], d["row"] = Path(f).name, np.arange(len(d))
        parts.append(d)
    if not parts:
        raise SystemExit(f"no recordings in {flows_dir}")
    d = pd.concat(parts, ignore_index=True)
    for col, default in (("ts_ms", np.nan), ("dst", ""), ("dport", np.nan), ("dir", "")):
        if col not in d:
            d[col] = default
    d["day"] = np.where(d.ts_ms.notna(), pd.to_datetime(d.ts_ms, unit="ms", utc=True, errors="coerce").dt.strftime("%Y-%m-%d"), LEGACY)
    return d


def syslog_epoch(line, ref):
    m = SYSLOG.match(line)
    if m:
        mon = MONTHS.index(m.group(1)) + 1
        year = ref.year if (mon, int(m.group(2))) <= (ref.month, ref.day + 1) else ref.year - 1
        return dt.datetime(year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=dt.timezone.utc).timestamp()
    try:                                                   # ISO: 2026-11-23T20:18:48.123+00:00
        return dt.datetime.fromisoformat(line[:32].split(" ")[0]).timestamp()
    except ValueError:
        return None


# ---------------------------------------------------------------- evidence per (source, day)
class Acc:
    def __init__(self):
        self.ssh_fail = self.ssh_invalid = self.ssh_ok = 0
        self.web_n = self.web_ok = self.web_bad = self.web_inject = self.web_login = 0
        self.web_probe, self.web_ua = set(), False
        self.flows = self.silent = self.two_way = self.out = self.probes = 0
        self.max_silent_min = self.max_ports_min = 0
        self.model_flagged = 0
        self.ports = Counter()


def day_of(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d")


def collect(flows, auth_lines, web_lines, ref, scanned=()):
    """Evidence accumulators keyed by (src, day). Log evidence on a dated day also feeds the 'legacy' bucket of that source."""
    acc = defaultdict(Acc)
    for ln in auth_lines:
        ts = syslog_epoch(ln, ref)
        if ts is None:
            continue
        m = SSH_FAIL.search(ln)
        if m:
            for key in ((m.group(2), day_of(ts)), (m.group(2), LEGACY)):
                acc[key].ssh_fail += 1
                acc[key].ssh_invalid += bool(m.group(1))
            continue
        m = SSH_OK.search(ln)
        if m:
            for key in ((m.group(1), day_of(ts)), (m.group(1), LEGACY)):
                acc[key].ssh_ok += 1
    for ln in web_lines:
        m = NGINX.match(ln)
        if not m:
            continue
        ip, when, req, status, ua = m.group(1), m.group(2), m.group(3), int(m.group(4)), m.group(5).lower()
        try:
            ts = dt.datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            continue
        parts = req.split()
        path = parts[1].lower() if len(parts) > 1 else ""
        for key in ((ip, day_of(ts)), (ip, LEGACY)):
            a = acc[key]
            a.web_n += 1
            a.web_ok += status < 400 and "mozilla" in ua
            a.web_bad += status in (400, 404)
            a.web_ua |= any(b in ua for b in BAD_UA)
            a.web_inject += any(p in path for p in INJECTION)
            if any(path.startswith(p) for p in PROBES):
                a.web_probe.add(path.split("?")[0])
            a.web_login += status in (401, 403) and any(h in path for h in ("login", "auth", "admin", "xmlrpc"))
    # flows
    flows = flows.sort_values(["src", "ts_ms"], kind="stable")
    silent = ((flows["Total Backward Packets"] == 0) & (flows["Total Fwd Packets"] <= 2)).values
    two_way = ((flows["Total Backward Packets"] > 0) & (flows["Bwd Packets Length Total"] > 0)).values
    flagged = (flows["score"] > 0.5).values
    probe = (flows.dport.isin(list(scanned)) & (flows["Bwd Packets Length Total"] == 0)).values        # a probe of a commonly scanned port that got no data back
    for i, (src, day, out, dport) in enumerate(zip(flows.src.values, flows.day.values, flows["dir"].values, flows.dport.values)):
        a = acc[(src, day)]
        a.flows += 1
        a.silent += silent[i]
        a.two_way += two_way[i]
        a.out += out == "out"
        a.model_flagged += flagged[i]
        a.probes += probe[i]
        if dport == dport:
            a.ports[int(dport)] += 1
    # per-minute bursts need timestamps (format 2)
    for src, g in flows[flows.ts_ms.notna()].groupby("src"):
        t = g.ts_ms.values / 1000.0
        if len(t) < 10:
            continue
        sil = ((g["Total Backward Packets"] == 0) & (g["Total Fwd Packets"] <= 2)).values
        ports = g.dport.values
        days = g.day.values
        c, ns, j = Counter(), 0, 0
        best = defaultdict(lambda: [0, 0])
        for i in range(len(t)):
            c[ports[i]] += 1
            ns += sil[i]
            while t[i] - t[j] > 60:
                c[ports[j]] -= 1
                ns -= sil[j]
                if c[ports[j]] == 0:
                    del c[ports[j]]
                j += 1
            b = best[days[i]]
            b[0], b[1] = max(b[0], ns), max(b[1], len(c))
        for day, (ms, mp) in best.items():
            acc[(src, day)].max_silent_min, acc[(src, day)].max_ports_min = ms, mp
    return acc


# ---------------------------------------------------------------- the decision
def decide(a, src, day, good, own, cfg):
    """(label, evidence list, confidence) for one source on one day. Pure."""
    if own or a.out > 0 and a.out == a.flows:
        return "own", ["this machine's own address or traffic it started"], "high"
    ssh, web, fl = cfg["ssh"], cfg["web"], cfg["flows"]
    attack = []
    typos = a.ssh_ok > 0 and a.ssh_fail < ssh["attempts_attack_despite_login"]      # someone who logged in that day: the failures were typos
    if not typos and (a.ssh_invalid >= ssh["invalid_user_attack"] or a.ssh_fail >= ssh["attempts_attack"]):
        attack.append(f"ssh: {a.ssh_fail} failed attempts, {a.ssh_invalid} for unknown users")
    if a.web_ua:
        attack.append("web: scanner user agent")
    if a.web_inject >= web["inject_hits"]:
        attack.append(f"web: {a.web_inject} injection-style requests")
    if len(a.web_probe) >= web["probe_paths"]:
        attack.append(f"web: {len(a.web_probe)} different probe paths")
    if a.web_n and a.web_bad >= web["bad_requests"] and a.web_bad >= web["bad_ratio"] * a.web_n:
        attack.append(f"web: {a.web_bad} of {a.web_n} requests were 400/404")
    if a.web_login >= web["login_fails"]:
        attack.append(f"web: {a.web_login} failed logins")
    flow_ev = []
    if day == LEGACY:
        if a.silent >= fl["silent_total_legacy"]:
            flow_ev.append(f"flows: {a.silent} unanswered connection attempts in the recording")
    else:
        if a.max_silent_min >= fl["silent_per_minute"]:
            flow_ev.append(f"flows: {a.max_silent_min} unanswered connection attempts in one minute")
        if a.max_ports_min >= fl["ports_per_minute"]:
            flow_ev.append(f"flows: {a.max_ports_min} different destination ports in one minute")
    if good:                                              # our own, known-good and proxy addresses make many unanswered connections: flow patterns prove nothing there
        flow_ev = []
    attack += flow_ev
    benign = []
    if good:
        benign.append("known-good range")
    if a.ssh_ok:
        benign.append(f"{a.ssh_ok} successful SSH logins")
    if a.web_ok >= web["normal_requests"] and not attack:
        benign.append(f"{a.web_ok} normal web requests")
    if a.flows >= fl["two_way_min_flows"] and a.two_way / a.flows >= fl["two_way_share"] and not attack:
        benign.append("ordinary two-way conversations")
    if attack and good:
        return "excluded", attack + ["but known-good address: a shared proxy, whose flows cannot be attributed"], "high"
    if attack:
        kinds = {e.split(":")[0] for e in attack}
        return "attack", attack, "high" if len(kinds) >= 2 or sum(1 for _ in attack) >= 2 else "medium"
    if not good and a.probes >= cfg["ports"]["suspect_probes"] and not a.ssh_ok:
        return "suspect", [f"ports: {a.probes} probes of commonly scanned ports that got no data back"], "low"
    if benign:
        strong = good or a.ssh_ok
        return "benign", benign, "high" if strong else "medium"
    return "unknown", [], "low"


def apply_decisions(label, evidence, conf, src, day, decisions):
    for d in decisions:
        if (d["net"] is None or in_nets(src, [d["net"]])) and d["day"] in ("", day):
            return d["label"], [f"human decision: {d['note']}"], "high"
    return label, evidence, conf


def read_decisions(path):
    out = []
    if path and Path(path).exists():
        for r in pd.read_csv(path, dtype=str).fillna("").to_dict("records"):
            try:
                net = ipaddress.ip_network(r["src"].strip(), strict=False)
            except ValueError:
                continue
            if r["label"] in ("attack", "benign", "unknown", "excluded", "own"):
                out.append({"net": net, "label": r["label"], "note": r.get("note", ""), "day": r.get("day", "")})
    return out


def label(flows, auth_lines, web_lines, good_nets, own_nets, decisions, cfg, ref=None):
    """Pure core. Returns (per-flow labels DataFrame, per-source-day report DataFrame)."""
    ref = ref or (dt.datetime.fromtimestamp(flows.ts_ms.max() / 1000, dt.timezone.utc) if flows.ts_ms.notna().any() else dt.datetime.now(dt.timezone.utc))
    acc = collect(flows, auth_lines, web_lines, ref, cfg["ports"]["commonly_scanned"])
    rows = []
    for (src, day), a in acc.items():
        if a.flows == 0:
            continue                                       # evidence about an address we recorded nothing for
        good = in_nets(src, good_nets)
        lab, ev, conf = decide(a, src, day, good, in_nets(src, own_nets), cfg)
        lab, ev, conf = apply_decisions(lab, ev, conf, src, day, decisions)
        rows.append({"src": src, "day": day, "label": lab, "confidence": conf, "flows": a.flows, "model_flagged": a.model_flagged,
                     "top_ports": " ".join(f"{p}:{n}" for p, n in a.ports.most_common(3)), "evidence": "; ".join(ev)})
    report = pd.DataFrame(rows).sort_values(["label", "flows"], ascending=[True, False]).reset_index(drop=True)
    lab = flows[["file", "row", "ts_ms", "src", "dst", "dport", "dir", "day"]].merge(report[["src", "day", "label", "confidence", "evidence"]], on=["src", "day"], how="left")
    lab["label"] = lab["label"].fillna("unknown")
    return lab, report


# ---------------------------------------------------------------- command line
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", default="data/vps/flows")
    ap.add_argument("--logs", default="data/vps/logs")
    ap.add_argument("--out", default="data/labels")
    ap.add_argument("--config", default="ai/labels.toml")
    a = ap.parse_args()
    cfg_text = Path(a.config).read_bytes()
    cfg = tomllib.loads(cfg_text.decode())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    flows = load_flows(a.flows)
    auth, web = [], []
    for f in sorted(glob.glob(str(Path(a.logs) / "auth.log*")) + glob.glob(str(Path(a.logs) / "secure*"))):
        with open_text(f) as fh:
            auth.extend(fh)
    for f in sorted(glob.glob(str(Path(a.logs) / "nginx_access.log*")) + glob.glob(str(Path(a.logs) / "access.log*"))):
        with open_text(f) as fh:
            web.extend(fh)
    good = read_networks(glob.glob(str(out / "known_good*.txt"))) + [ipaddress.ip_network(n) for n in BUILTIN_GOOD]
    own = read_networks(glob.glob(str(out / "own*.txt")))
    labels, report = label(flows, auth, web, good, own, read_decisions(out / "decisions.csv"), cfg)
    labels.to_parquet(out / "labels.parquet", index=False)
    report.to_csv(out / "sources_report.csv", index=False)
    prov = hashlib.sha256(cfg_text + "".join(sorted(f"{p.name}:{p.stat().st_size}" for p in Path(a.flows).glob("flows-*"))).encode()).hexdigest()[:16]
    lines = [f"label_sources v{VERSION}; inputs hash {prov}; {len(flows)} flows from {flows.src.nunique()} sources; {len(auth)} auth lines, {len(web)} web lines", ""]
    lines.append(f"{'label':10} {'source-days':>11} {'flows':>9}")
    for L in ("attack", "suspect", "benign", "unknown", "excluded", "own"):
        r = report[report.label == L]
        lines.append(f"{L:10} {len(r):11} {int(r.flows.sum()):9}")
    # only days recorded by the current model: the recorded score of the first (format 1, 'legacy') recordings came from the old model
    flagged_unknown = report[(report.label == "unknown") & (report.model_flagged > 0) & (report.day != LEGACY)].sort_values("model_flagged", ascending=False).head(15)
    conflicts = report[(report.label == "excluded")]
    lines += ["", "REVIEW 1: sources the model flagged although no evidence says attack (confirm they are benign: they become hard negatives)"]
    lines += [f"  {r.src} {r.day} flows={r.flows} flagged={r.model_flagged} ports={r.top_ports}" for r in flagged_unknown.itertuples()]
    suspects = report[report.label == "suspect"].sort_values("flows", ascending=False).head(12)
    lines += ["", "REVIEW 1b: suspects (probes of commonly scanned ports): decide them in decisions.csv; they stay out of training until then"]
    lines += [f"  {r.src} {r.day} flows={r.flows} flagged={r.model_flagged} ports={r.top_ports}" for r in suspects.itertuples()]
    lines += ["", "REVIEW 2: attack evidence on a known-good (shared proxy) address: excluded from training"]
    lines += [f"  {r.src} {r.day} flows={r.flows} {r.evidence[:90]}" for r in conflicts.itertuples()]
    lines += ["", "REVIEW 3: biggest unknown sources (spot-check a few: this is the contamination you accept)"]
    lines += [f"  {r.src} {r.day} flows={r.flows} ports={r.top_ports}" for r in report[report.label == "unknown"].head(10).itertuples()]
    (out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nwrote {out / 'labels.parquet'}, {out / 'sources_report.csv'}, {out / 'summary.txt'}")


if __name__ == "__main__":
    sys.exit(main())
