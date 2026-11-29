"""Collect REAL benign flows on a Linux host with `cloudily-agent sniff --dump`, while a mixed benign workload runs on it.
Output: a CSV (src, score, 45 features per flow) and a summary: flows scored, flows over the threshold, and the false-positive rate per 1,000 flows.

    python tests/live/board/benign_capture.py [seconds] [out.csv]       (BOARD_HOST, BOARD_USER, BOARD_PASSWORD; binary: dist/cloudily-agent-aarch64)
Every flow here is benign by construction (our own workload), so any flagged flow is a false positive. Note: a flow table that sees only
this host's traffic is not a server's traffic: use it to find false positives, not to claim a production FPR.
"""
import os
import sys
import time
from pathlib import Path

import paramiko

SECS = int(sys.argv[1]) if len(sys.argv) > 1 else 600
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "data/benign_board.csv")
BIN = Path(os.environ.get("AGENT_BIN", Path(__file__).resolve().parents[3] / "dist/cloudily-agent-aarch64"))
PW = os.environ["BOARD_PASSWORD"]

WORKLOAD = r"""
sites="https://www.google.com https://www.wikipedia.org https://www.github.com https://www.cloudflare.com https://www.debian.org https://news.ycombinator.com https://www.python.org https://www.rust-lang.org https://httpbin.org/get https://api.github.com https://www.bbc.com https://stackoverflow.com"
end=$(( $(date +%s) + __SECS__ ))
while [ $(date +%s) -lt $end ]; do
  for s in $sites; do curl -s -o /dev/null -m 15 "$s" & done
  nslookup www.example.com >/dev/null 2>&1 &
  ping -c 3 -W 1 8.8.8.8 >/dev/null 2>&1 &
  curl -s -o /dev/null -m 40 https://speed.cloudflare.com/__down?bytes=5000000 &
  curl -s -o /dev/null -m 20 http://deb.debian.org/debian/dists/stable/InRelease &
  wait
  sleep 3
done
"""

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(os.environ["BOARD_HOST"], username=os.environ["BOARD_USER"], password=PW, timeout=15)
sftp = ssh.open_sftp()
sftp.put(str(BIN), "/tmp/cloudily-sniff"); sftp.chmod("/tmp/cloudily-sniff", 0o755)
sftp.open("/tmp/workload.sh", "w").write(WORKLOAD.replace("__SECS__", str(SECS)))


def run(cmd, t=60):
    _, o, e = ssh.exec_command(cmd, timeout=t)
    return o.read().decode() + e.read().decode()


sudo = f"echo '{PW}' | sudo -S -p '' "
run("(setsid nohup sh /tmp/workload.sh > /tmp/workload.log 2>&1 < /dev/null &)")
run(sudo + f"sh -c '(setsid nohup /tmp/cloudily-sniff sniff --secs {SECS} --dump /tmp/benign.csv > /tmp/sniff.log 2>&1 < /dev/null &)'")
print(f"capturing {SECS}s on {os.environ['BOARD_HOST']} ...", flush=True)
time.sleep(SECS + 25)
log = run("tail -3 /tmp/sniff.log")
OUT.parent.mkdir(parents=True, exist_ok=True)
sftp.get("/tmp/benign.csv", str(OUT))
print(log)

n = flagged = 0
by_src = {}
for line in OUT.read_text().splitlines()[1:]:
    src, score = line.split(",", 2)[:2]
    n += 1
    if float(score) > 0.5:
        flagged += 1
        by_src[src] = by_src.get(src, 0) + 1
print(f"flows scored: {n}  flagged: {flagged}  FPR: {1000 * flagged / max(n, 1):.1f} per 1,000 flows  (sample: {n} flows, {SECS}s)")
print("flagged by source:", dict(sorted(by_src.items(), key=lambda x: -x[1])[:10]))
