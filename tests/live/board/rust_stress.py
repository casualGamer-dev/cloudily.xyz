"""Stress the Rust agent's `sniff` pipeline (capture -> batched scoring) on the board, with the same load as the Python agent tests.

  A. scoring ramp: flows generated ON the board (loadgen.py, several processes for high rates) -> capture -> score
  B. packet flood from this PC (UDP, 500..40,000 packets/s) while the board captures live

Usage: python rust_stress.py [path to the aarch64 cloudily-agent binary]
Optional: SCORING_RATES=300,1000 FLOOD_RATES=20000 limit the stages (an empty value skips that part).
"""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (passwordless sudo on the board). Paths on the board assume /home/arduino.
import math
import os as _os
import re
import socket
import sys
import threading
import time
from pathlib import Path

import paramiko

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "agent-rs/target/aarch64-unknown-linux-musl/release/cloudily-agent"
HOST = _os.environ["BOARD_HOST"]
SECS = 32          # length of one sniff run
LOAD_SECS = 26     # length of one load stage inside it

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(HOST, username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"], timeout=15)
ssh.get_transport().set_keepalive(20)


def board(cmd, t=120):
    _, o, e = ssh.exec_command(cmd, timeout=t)
    return (o.read().decode() + e.read().decode()).strip()


def start(cmd):   # a command that keeps running on the board; returns its stdout stream
    return ssh.exec_command(cmd)[1]


# ---- deploy
sf = ssh.open_sftp()
board("mkdir -p ~/cloudily-rs/models")
sf.put(str(BIN), "/home/arduino/cloudily-rs/cloudily-agent")
for f in ("cloudboot.bin", "cloudboot_meta.json"):
    sf.put(str(ROOT / "models" / f), f"/home/arduino/cloudily-rs/models/{f}")
sf.put(str(Path(__file__).with_name("loadgen.py")), "/home/arduino/loadgen.py")
board("chmod +x ~/cloudily-rs/cloudily-agent")
print("deployed", BIN.name, f"({BIN.stat().st_size / 1e6:.2f} MB) to the board")
board("sudo pkill -f '[c]loudboot.agent run'; sudo pkill -f '[l]oadgen.py'; sleep 1")   # nothing else may capture or load the board
board("sudo ip addr add 203.0.113.1/32 dev lo; sudo ip addr add 203.0.113.9/32 dev lo")

PROBE = ("P=$(pgrep -f '[c]loudily-agent sniff' | tail -1); echo $(awk '{print $14+$15}' /proc/$P/stat) $(ps -o rss= -p $P) "
         "$(($(cat /sys/class/thermal/thermal_zone0/temp)/1000))")


def stage(load):
    """Run one sniff for SECS seconds; `load()` is started 2 s in and returns a summary string. Returns the measured row."""
    board("rm -f ~/cloudily-rs/sniff.log")
    board("cd ~/cloudily-rs && (sudo ./cloudily-agent sniff --models models --secs %d > sniff.log 2>&1 &)" % SECS)
    time.sleep(2)
    extra = []
    t = threading.Thread(target=lambda: extra.append(load()))
    t.start()
    time.sleep(5)
    t1, rss1, _ = map(int, board(PROBE).split())
    time.sleep(20)
    t2, rss2, temp = map(int, board(PROBE).split())
    t.join()
    time.sleep(max(0, SECS + 3 - 27 - 2))
    rows = [list(map(int, l.split())) for l in board("cat ~/cloudily-rs/sniff.log").splitlines() if l.split() and l.split()[0].isdigit() and len(l.split()) == 8]
    steady = [r for r in rows if 6 <= r[0] <= 26] or rows
    avg = lambda i: sum(r[i] for r in steady) / max(len(steady), 1)
    last = rows[-1] if rows else [0] * 8
    return {"pkts": avg(1), "scored": avg(2), "cpu": (t2 - t1) / 20, "rss": max(rss1, rss2) // 1024, "kdrop": last[4], "dropped": last[5],
            "rejected": last[6], "pending": max((r[7] for r in rows), default=0), "temp": temp, "note": extra[0] if extra else ""}


def scoring_load(fps):
    def go():
        n = max(1, math.ceil(fps / 1400))                       # one python generator manages ~1,400 flows/s on this board
        outs = [start(f"sudo python3 /home/arduino/loadgen.py {fps / n:.0f} {LOAD_SECS}") for _ in range(n)]
        sent = 0
        for o in outs:
            m = re.search(r"sent (\d+) flows", o.read().decode())
            sent += int(m.group(1)) if m else 0
        return f"{n} generator(s), {sent / LOAD_SECS:.0f} flows/s actually sent"
    return go


def flood(pps):
    def go():
        stop, sent, every = time.time() + LOAD_SECS, [0], max(1, int(pps / max(pps / 10, 1)))

        def worker():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            per, n = pps / 4, 0
            batch = max(1, int(per / 50))
            while time.time() < stop:
                t0 = time.time()
                for _ in range(batch):
                    if n % every == 0:
                        s.close(); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.sendto(b"x" * 64, (HOST, 9)); n += 1
                    except OSError:   # the sender's own socket buffer is full (Windows: WinError 10055): back off, the test must not die
                        time.sleep(0.001)
                sent[0] += batch
                time.sleep(max(0, batch / per - (time.time() - t0)))
        ts = [threading.Thread(target=worker) for _ in range(4)]
        [x.start() for x in ts]; [x.join() for x in ts]
        return f"{sent[0] / LOAD_SECS:.0f} pkt/s sent"
    return go


def show(label, r, title=None):
    if title:
        print(f"\n{title}\n{H}")
    print(f"{label:>10}  {r['pkts']:9.0f} {r['scored']:9.0f} {r['cpu']:6.0f}% {r['rss']:5d}MB {r['pending']:8d} {r['dropped']:8d} {r['kdrop']:9d} {r['rejected']:8d} {r['temp']:5d}C  {r['note']}", flush=True)


def rates(name, default):   # SCORING_RATES / FLOOD_RATES: comma-separated lists to run only some stages (empty = none)
    return [int(x) for x in _os.environ.get(name, default).split(",") if x]


H = "   offered   pkts/s   scored/s   CPU   RSS    max-pend  dropped  kern-drop rejected  temp  load"
try:
    for i, fps in enumerate(rates("SCORING_RATES", "300,1000,1500,3000,6000,9000")):
        show(f"{fps}f/s", stage(scoring_load(fps)), "A. scoring ramp (flows generated on the board)" if i == 0 else None)
    for i, pps in enumerate(rates("FLOOD_RATES", "500,5000,10000,20000,30000,40000")):
        show(f"{pps}pps", stage(flood(pps)), "B. packet flood from the PC (flows are scored too: this sniff has no allowlist)" if i == 0 else None)
finally:
    board("sudo pkill -f '[c]loudily-agent sniff'; sudo pkill -f '[l]oadgen.py'; sudo ip addr del 203.0.113.1/32 dev lo; sudo ip addr del 203.0.113.9/32 dev lo")
    print("\ncleaned up (aliases removed)")
