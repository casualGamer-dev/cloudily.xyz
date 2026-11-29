"""Replay the stored real traffic through the CURRENT detection rules and fail if a change made them worse.

    python tests/replay_check.py            run both replays and compare with tests/replay_limits.toml
    python tests/replay_check.py --update   print the numbers in limits format (after a deliberate change, review and copy them over)

Needs data/vps/logs/ (python scripts/vps_deploy.py fetch-logs), data/vps/flows_v2.csv and data/labels/sources_report.csv (ai/label_sources.py). Uses the
agent's own replay examples, so it tests the Rust rules with their default thresholds, with the logs' own timestamps driving the windows.
Two numbers matter:
  * false alarms: sources that logged in successfully over SSH (known legitimate) but a rule flagged anyway. The limit is 0 and should stay 0.
  * catch rate: sources the labelling calls attackers that the rules flag. A floor, so a change cannot quietly make the rules blind.
"""
import glob
import gzip
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
LOGS, FLOWS, REPORT = ROOT / "data/vps/logs", ROOT / "data/vps/flows_v2.csv", ROOT / "data/labels/sources_report.csv"
LIMITS = ROOT / "tests/replay_limits.toml"
ACCEPTED = re.compile(r"Accepted \S+ for \S+ from (\d+\.\d+\.\d+\.\d+)")


def rotated(prefix):
    """Log files oldest first: name.N.gz ... name.1, then name itself."""
    def n(p):
        m = re.search(r"\.(\d+)(?:\.gz)?$", p)
        return -int(m.group(1)) if m else 1
    return sorted(glob.glob(str(LOGS / (prefix + "*"))), key=n)


def text(path):
    return (gzip.open(path, "rt", errors="replace") if path.endswith(".gz") else open(path, errors="replace")).read()


def replay(example, *files):
    r = subprocess.run(["cargo", "run", "--release", "-q", "--example", example, "--", *map(str, files)], cwd=ROOT / "agent-rs", capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{example} failed:\n{r.stderr[-2000:]}")
    return [l.split(",", 3) for l in r.stdout.splitlines() if l.count(",") >= 3]


def main():
    for p in (LOGS, FLOWS, REPORT):
        if not p.exists():
            sys.exit(f"missing {p} (see the header of this file)")
    tmp = ROOT / "data/replay_tmp"
    tmp.mkdir(exist_ok=True)
    auth, web = tmp / "auth.txt", tmp / "nginx.txt"
    auth_text = "".join(text(f) for f in rotated("auth.log"))
    auth.write_text(auth_text)
    web.write_text("".join(text(f) for f in rotated("nginx_access.log")))
    det = replay("replay_logs", auth, web) + replay("replay_flows", FLOWS)
    flagged = {ip for ip, *_ in det}
    legit = set(ACCEPTED.findall(auth_text))
    rep = pd.read_csv(REPORT)
    attackers = set(rep[rep.label == "attack"].src)
    seen_attackers = attackers & (set(rep.src))
    got = {
        "flagged_sources": len(flagged),
        "false_alarms": len(flagged & legit),
        "attackers_caught": len(flagged & attackers),
        "attackers_total": len(attackers),
    }
    got["catch_rate"] = round(got["attackers_caught"] / max(1, got["attackers_total"]), 3)
    print(f"{got}")
    if "--update" in sys.argv:
        return
    lim = tomllib.loads(LIMITS.read_text())
    bad = []
    if got["false_alarms"] > lim["max_false_alarms"]:
        bad.append(f"false alarms {got['false_alarms']} > {lim['max_false_alarms']}: {sorted(flagged & legit)[:10]}")
    if got["catch_rate"] < lim["min_catch_rate"]:
        bad.append(f"catch rate {got['catch_rate']} < {lim['min_catch_rate']}")
    if got["flagged_sources"] > lim["max_flagged_sources"]:
        bad.append(f"flagged sources {got['flagged_sources']} > {lim['max_flagged_sources']} (a rule became much noisier)")
    print("REPLAY CHECK PASSED" if not bad else "REPLAY CHECK FAILED:\n  " + "\n  ".join(bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
