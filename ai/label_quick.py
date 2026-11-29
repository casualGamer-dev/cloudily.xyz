"""L0 of docs/LABELLING_PLAN.md: a first, address-level pass. Match every recorded source against evidence from OUTSIDE the model (the server's SSH and web logs,
known-good ranges, flow behavior) and show how each model treats each group.

    python ai/label_quick.py            reads data/vps/flows/*.csv[.gz], data/vps/logs/*, data/labels/known_good_*.txt ; writes data/labels/sources_report_l0.csv

Labels per source: attack | benign | unknown | excluded (attack evidence on a shared proxy address: cannot say whose flows they are).
This first pass uses all the retained log history as evidence about an address (an address that guessed SSH passwords last week is not a normal visitor today);
the full pipeline (L4) works per source and day with timestamps.
"""
import glob
import gzip
import ipaddress
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, ".")
from ai.data_v2 import FEATURES
from cloudboot.detector import Detector

ROOT = Path(".")
OWN = {"152.67.7.144"}                                    # this server's public address

IP = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
SSH_FAIL = re.compile(r"sshd\[\d+\]: (?:Failed \w+ for (?:invalid user )?\S+ from " + IP + r"|Invalid user \S* from " + IP + r"|Connection closed by invalid user \S+ " + IP + r"|Unable to negotiate with " + IP + r")")
SSH_INVALID = re.compile(r"sshd\[\d+\]: (?:Failed \w+ for invalid user \S+ from " + IP + r"|Invalid user \S* from " + IP + ")")
SSH_OK = re.compile(r"sshd\[\d+\]: Accepted (?:publickey|password) for \S+ from " + IP)
NGINX = re.compile(r'^' + IP + r' \S+ \S+ \[[^\]]+\] "([^"]*)" (\d{3}) \S+ "[^"]*" "([^"]*)"')
BAD_UA = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wfuzz", "hydra", "acunetix", "wpscan", "feroxbuster")
INJECTION = ("union select", "' or '1'='1", "../", "/etc/passwd", "<script", "${jndi:", "sleep(", "base64_decode(", "eval(", "cmd.exe")
PROBES = ("/.env", "/.git", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/admin.php", "/config.php", "/cgi-bin/", "/vendor/phpunit", "/actuator", "/boaform", "/hnap1", "/shell.php", "/phpinfo.php", "/.aws")


def lines(path):
    op = gzip.open if str(path).endswith(".gz") else open
    with op(path, "rt", errors="replace") as f:
        yield from f


def networks(files):
    out = []
    for f in files:
        for ln in Path(f).read_text().split():
            try:
                out.append(ipaddress.ip_network(ln.strip()))
            except ValueError:
                pass
    return out


def main():
    # ---------------- evidence from the logs
    ssh_fail, ssh_invalid, ssh_ok = defaultdict(int), defaultdict(int), defaultdict(int)
    for f in glob.glob("data/vps/logs/auth.log*") + glob.glob("data/vps/logs/secure*"):
        for ln in lines(f):
            m = SSH_FAIL.search(ln)
            if m:
                ssh_fail[next(g for g in m.groups() if g)] += 1
            m = SSH_INVALID.search(ln)
            if m:
                ssh_invalid[next(g for g in m.groups() if g)] += 1
            m = SSH_OK.search(ln)
            if m:
                ssh_ok[m.group(1)] += 1
    web = defaultdict(lambda: {"n": 0, "ok": 0, "bad": 0, "probe": set(), "inject": 0, "scanner_ua": False, "login_fail": 0})
    for f in glob.glob("data/vps/logs/nginx_access.log*"):
        for ln in lines(f):
            m = NGINX.match(ln)
            if not m:
                continue
            ip, req, status, ua = m.group(1), m.group(2), int(m.group(3)), m.group(4).lower()
            parts = req.split()
            path = parts[1].lower() if len(parts) > 1 else ""
            w = web[ip]
            w["n"] += 1
            w["ok"] += status < 400 and "mozilla" in ua
            w["bad"] += status in (400, 404)
            w["scanner_ua"] |= any(b in ua for b in BAD_UA)
            w["inject"] += any(p in path for p in INJECTION)
            if any(path.startswith(p) for p in PROBES):
                w["probe"].add(path.split("?")[0])
            w["login_fail"] += status in (401, 403) and any(h in path for h in ("login", "auth", "admin", "xmlrpc"))

    # ---------------- the recorded flows
    files = sorted(glob.glob("data/vps/flows/flows-*"))
    d = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
    if "dir" in d.columns:                                   # recorder format 2: leave out what this machine started itself
        d = d[d["dir"] == "in"].reset_index(drop=True)
    X = d[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32).values
    d["old"] = Detector("data/model_v1/cloudboot.bin", "data/model_v1/cloudboot_meta.json").score(X)   # the v1 model, taken from git (models/ now holds the candidate)
    d["new"] = Detector("models/candidate/cloudboot.bin", "models/candidate/cloudboot_meta.json").score(X)
    d["silent"] = (d["Total Backward Packets"] == 0) & (d["Total Fwd Packets"] <= 2)       # a tiny flow nobody answered
    d["two_way"] = (d["Total Backward Packets"] > 0) & (d["Bwd Packets Length Total"] > 0)

    known = networks(glob.glob("data/labels/known_good_*.txt")) + [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8")]
    def good(ip):
        a = ipaddress.ip_address(ip)
        return ip in OWN or any(a in n for n in known)

    # ---------------- label every source
    rows = []
    for src, g in d.groupby("src"):
        w = web.get(src)
        attack = []
        if ssh_invalid.get(src) or ssh_fail.get(src, 0) >= 3:
            attack.append(f"ssh failures={ssh_fail.get(src, 0)} invalid-user={ssh_invalid.get(src, 0)}")
        if w:
            if w["scanner_ua"]:
                attack.append("web scanner user agent")
            if w["inject"] >= 1:
                attack.append(f"web injection x{w['inject']}")
            if len(w["probe"]) >= 3:
                attack.append(f"web probe paths x{len(w['probe'])}")
            if w["bad"] >= 20 and w["bad"] >= 0.7 * w["n"]:
                attack.append(f"web 404 wall {w['bad']}/{w['n']}")
            if w["login_fail"] >= 10:
                attack.append(f"web login failures x{w['login_fail']}")
        if g["silent"].sum() >= 10 and not good(src):          # our own and known-good addresses make many unanswered connections (outbound traffic): not evidence
            attack.append(f"{int(g['silent'].sum())} silent tiny flows (scan pattern)")
        benign = []
        if good(src):
            benign.append("known-good range")
        if ssh_ok.get(src):
            benign.append("successful ssh login")
        if w and w["ok"] >= 2 and not attack:
            benign.append(f"{w['ok']} normal web requests")
        if g["two_way"].mean() >= 0.8 and len(g) >= 3 and not attack:
            benign.append("two-way conversations")
        if attack and good(src):
            label = "excluded"
        elif attack:
            label = "attack"
        elif benign:
            label = "benign"
        else:
            label = "unknown"
        rows.append({"src": src, "label": label, "flows": len(g), "old_flagged": int((g.old > .5).sum()), "new_flagged": int((g.new > .5).sum()),
                     "evidence": "; ".join(attack + benign)})
    R = pd.DataFrame(rows).sort_values(["label", "flows"], ascending=[True, False])
    Path("data/labels").mkdir(parents=True, exist_ok=True)
    R.to_csv("data/labels/sources_report_l0.csv", index=False)

    # ---------------- what it says
    lab = dict(zip(R.src, R.label))
    d["label"] = d.src.map(lab)
    print(f"{len(d)} flows from {d.src.nunique()} sources; logs: {sum(1 for _ in ssh_fail)} sources with SSH failures, {len(web)} web client addresses\n")
    print(f"{'label':10} {'sources':>8} {'flows':>8}   old model flagged   candidate flagged")
    for L in ("attack", "excluded", "benign", "unknown"):
        g = d[d.label == L]
        if len(g):
            print(f"{L:10} {R[R.label == L].shape[0]:8} {len(g):8}   {100 * (g.old > .5).mean():6.1f}% of flows   {100 * (g.new > .5).mean():6.1f}% of flows")
    print("\nsources labelled attack:")
    print(R[R.label == "attack"][["src", "flows", "old_flagged", "new_flagged", "evidence"]].head(12).to_string(index=False))
    print("\nbenign-labelled sources the candidate still flags:", R[(R.label == "benign") & (R.new_flagged > 0)][["src", "flows", "new_flagged", "evidence"]].to_string(index=False) or "none")
    print("\nunknown sources (no evidence) with the most flows:")
    print(R[R.label == "unknown"][["src", "flows", "old_flagged", "new_flagged"]].head(6).to_string(index=False))


if __name__ == "__main__":
    main()
