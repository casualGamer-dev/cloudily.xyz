"""The FULL Python agent vs the FULL Rust agent on the Uno Q, under the same load, measured the same way.

  python compare_agents.py python|rust [--soak MINUTES] [--skip-ramp] [--skip-flood]

Per stage it starts the chosen agent (live capture, inert: no firewall rules, nothing published), generates load, and reports
throughput (from the agent's own telemetry), CPU and RAM (from the board's process table), drops and temperature.
  A. scoring ramp: flows generated ON the board by a Rust generator (so the generator is never the bottleneck), 4 packets per flow
  B. packet flood from this PC over the network (UDP, 5,000..30,000 packets/s): capture cost only, LAN sources are allowlisted in both agents
  C. soak: 300 flows/s for N minutes, one sample per minute (RSS, threads, fds, CPU, drops)
"""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (passwordless sudo), CLOUDILY_API (reachable from the board), DEV_USER (the dashboard user that owns the
# node, e.g. globex-1795379290). The Python agent is expected in ~/cloudily (venv + enrolled data), the Rust one is deployed to ~/cloudily-rs by this script.
import math
import os as _os
import socket
import sys
import threading
import time
from pathlib import Path

import paramiko
import requests

ROOT = Path(__file__).resolve().parents[3]
VARIANT = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] in ("python", "rust") else sys.exit(__doc__)
SOAK = int(sys.argv[sys.argv.index("--soak") + 1]) if "--soak" in sys.argv else 0
API = _os.environ["CLOUDILY_API"]
H = {"X-Dev-User": _os.environ["DEV_USER"]}
HOST = _os.environ["BOARD_HOST"]
NODE = "uno-q" if VARIANT == "python" else "uno-q-rs"
RS = "/home/arduino/cloudily-rs"
PY = "/home/arduino/cloudily"
PGREP = "[c]loudboot.agent run" if VARIANT == "python" else "[c]loudily-agent run"
AGENT_ENV = f"CLOUDILY_BACKEND={API} SENSOR=capture POLL_SEC=2 CONFIG_SEC=2 TELEMETRY_SEC=2"
RUN = (f"cd {PY} && sudo env {AGENT_ENV} CLOUDBOOT_HOME={PY}/data .venv/bin/python -m cloudboot.agent run" if VARIANT == "python" else
       f"cd {RS} && sudo env {AGENT_ENV} CLOUDBOOT_HOME={RS}/data CLOUDBOOT_MODELS={RS}/models ./cloudily-agent run")

ssh = None


def connect():
    global ssh
    for attempt in range(1, 7):   # the board is on Wi-Fi: a connect can time out on a bad second
        try:
            ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(HOST, username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"], timeout=20)
            ssh.get_transport().set_keepalive(15)
            return
        except Exception as e:
            if attempt == 6:
                raise
            print(f"ssh connect failed ({e.__class__.__name__}), retrying", flush=True)
            time.sleep(5)


def board(cmd, t=120):
    for attempt in (1, 2):
        try:
            _, o, e = ssh.exec_command(cmd, timeout=t)
            return (o.read().decode() + e.read().decode()).strip()
        except Exception:
            if attempt == 2:
                raise
            connect()


def start(cmd):
    return ssh.exec_command(cmd)[1]


connect()

# ---- deploy the Rust agent and the generator, enroll the Rust node once
if VARIANT == "rust":
    sf = ssh.open_sftp()
    board(f"mkdir -p {RS}/models {RS}/data")
    target = ROOT / "agent-rs/target/aarch64-unknown-linux-musl/release"
    sf.put(str(target / "cloudily-agent"), f"{RS}/cloudily-agent")
    for f in ("cloudboot.bin", "cloudboot_meta.json", "replay_sample.cbr"):
        sf.put(str(ROOT / "models" / f), f"{RS}/models/{f}")
    board(f"chmod +x {RS}/cloudily-agent")
    if "agent.json" not in board(f"ls {RS}/data"):
        tok = requests.post(API + "/v1/enrollment-tokens", headers=H).json()["token"]
        print(board(f"cd {RS} && sudo env CLOUDBOOT_HOME={RS}/data ./cloudily-agent enroll --token {tok} --backend {API} --name {NODE}"))
sf = ssh.open_sftp()
sf.put(str(ROOT / "agent-rs/target/aarch64-unknown-linux-musl/release/examples/loadgen"), "/home/arduino/loadgen-rs")
board("chmod +x /home/arduino/loadgen-rs")


def node():
    return next(n for n in requests.get(API + "/v1/nodes", headers=H, timeout=20).json() if n["name"] == NODE)


def status():
    return requests.get(f"{API}/v1/nodes/{node_id}", headers=H, timeout=20).json()


def proc():
    """(cpu ticks, rss KB, threads, fds, temp C) of the running agent."""
    return tuple(int(x) for x in board(
        f"P=$(pgrep -f '{PGREP}' | tail -1); echo $(awk '{{print $14+$15}}' /proc/$P/stat) $(ps -o rss= -p $P) $(ls /proc/$P/task | wc -l) "
        f"$(sudo ls /proc/$P/fd | wc -l) $(($(cat /sys/class/thermal/thermal_zone0/temp)/1000))").split())


# ---- start the chosen agent, make the test inert
board("sudo pkill -f '[c]loudboot.agent run'; sudo pkill -f '[c]loudily-agent run'; sudo pkill -f '[l]oadgen'; sleep 2")
board(f"(setsid nohup sh -c '{RUN}' > {RS if VARIANT == 'rust' else PY}/agent.log 2>&1 < /dev/null &)")
node_id = None
t0 = time.time()
while time.time() - t0 < 120:
    try:
        node_id = node_id or node()["id"]
        st = status()
        # a status from THIS process: the node can look online from a previous run, and the agent reads its own addresses at start-up, so the test
        # addresses may only be added once the new agent has really started. Its age on the board must match the uptime it reports, and be >= 15 s.
        age = int(board(f"ps -o etimes= -p $(pgrep -f '{PGREP}' | tail -1)") or -1)
        if st["online"] and "capture" in st["status"] and age >= 15 and abs(st["status"].get("uptime_sec", -99) - age) <= 4:
            break
    except Exception:
        pass
    time.sleep(3)
else:
    sys.exit("the agent did not come online with live capture")
print(f"\n=== {VARIANT} agent online as {NODE}: {st['status'].get('agent_version')} ===")
requests.patch(f"{API}/v1/nodes/{node_id}/config", json={"enforce": False}, headers=H).raise_for_status()
requests.patch(API + "/v1/tenant", json={"sharing": False}, headers=H).raise_for_status()
board("for i in 1 9 11 12 13 14 15 16 17; do sudo ip addr add 203.0.113.$i/32 dev lo; done")
time.sleep(30)   # warm-up: start-up work (config, model sync, first telemetry) must not be measured as load
base_ticks, base_rss, base_thr, base_fds, _ = proc()
print(f"idle: RSS {base_rss // 1024} MB, {base_thr} threads, {base_fds} fds")


def rate(samples, key):
    """Per-second rate from the moments the telemetry value actually changed (it updates every 2 s)."""
    ch = [(t, v[key]) for (t, v) in samples]
    if not ch:
        return 0.0
    first = next(((t, v) for (t, v) in ch if v != ch[0][1]), None)
    last = next((ch[i] for i in range(len(ch) - 1, 0, -1) if ch[i][1] != ch[i - 1][1]), None)
    return (last[1] - first[1]) / (last[0] - first[0]) if first and last and last[0] > first[0] else 0.0


def stage(label, load, secs=40):
    gen = {}
    th = threading.Thread(target=lambda: gen.update(out=load(secs)))
    th.start()
    time.sleep(8)                                         # let the load settle
    t_a, rss_a, *_ = proc(); t_start = time.time()
    samples = []
    while time.time() - t_start < 25:
        try:
            s = status()["status"]
            samples.append((time.time(), {"flows": s["stats"]["flows"], "packets": s.get("capture", {}).get("packets", 0)}))
        except Exception:
            pass
        time.sleep(1)
    t_b, rss_b, thr, fds, temp = proc(); span = time.time() - t_start
    th.join()
    full = status()["status"]
    if rate(samples, "flows") == 0 and label.endswith("flows/s"):
        print("   !! INVALID STAGE: no flows were scored (the agent is ignoring the generator addresses?) - do not use this row", flush=True)
    c = full.get("capture", {})
    print(f"{label:>12} {rate(samples, 'flows'):9.0f} {rate(samples, 'packets'):9.0f} {(t_b - t_a) / span:6.0f}% {max(rss_a, rss_b) // 1024:5d}MB {thr:4d} "
          f"{c.get('flows_dropped', 0):8d} {c.get('kernel_drops', 0):9d} {c.get('pending_flows', 0):7d} {temp:4d}C  [flows={full['stats']['flows']} ignored={full['stats']['ignored']}] {gen.get('out', '')}", flush=True)


def scoring(fps):
    def go(secs):
        return board(f"sudo /home/arduino/loadgen-rs {fps} {secs}", t=secs + 30)
    return go


def flood(pps):
    def go(secs):
        stop, sent = time.time() + secs, [0]
        every = 10

        def worker():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            per, n, batch = pps / 4, 0, max(1, int(pps / 4 / 50))
            while time.time() < stop:
                t0 = time.time()
                for _ in range(batch):
                    if n % every == 0:
                        s.close(); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.sendto(b"x" * 64, (HOST, 9)); n += 1
                    except OSError:
                        time.sleep(0.001)
                sent[0] += batch
                time.sleep(max(0, batch / per - (time.time() - t0)))
        ts = [threading.Thread(target=worker) for _ in range(4)]
        [t.start() for t in ts]; [t.join() for t in ts]
        return f"{sent[0] / secs:.0f} pkt/s sent"
    return go


def rates(name, default):   # SCORING_RATES / FLOOD_RATES: comma-separated lists to run only some stages (empty = none)
    return [int(x) for x in _os.environ.get(name, default).split(",") if x]


HDR = f"{'load':>12} {'scored/s':>9} {'pkts/s':>9} {'CPU':>7} {'RSS':>7} {'thr':>4} {'dropped':>8} {'kern-drop':>9} {'pending':>7} {'temp':>5}"
try:
    if "--skip-ramp" not in sys.argv:
        print("\nA. scoring ramp (flows generated on the board)\n" + HDR)
        for fps in rates("SCORING_RATES", "300,1000,1500,3000,6000,10000"):
            stage(f"{fps} flows/s", scoring(fps))
    if "--skip-flood" not in sys.argv:
        print("\nB. packet flood from the PC (capture cost; LAN sources are not scored)\n" + HDR)
        for pps in rates("FLOOD_RATES", "5000,10000,20000,30000"):
            stage(f"{pps} pkt/s", flood(pps))
    if SOAK:
        print(f"\nC. soak: 300 flows/s for {SOAK} minutes\n  min   RSS thr fds   CPU  temp   scored  dropped kern-drop pending")
        gen = start(f"sudo /home/arduino/loadgen-rs 300 {SOAK * 60 + 20}")
        prev = proc()[0]; rows = []
        for m in range(1, SOAK + 1):
            time.sleep(60)
            t, rss, thr, fds, temp = proc(); s = status()["status"]; c = s.get("capture", {})
            rows.append((rss // 1024, thr, fds, (t - prev) / 60))
            print(f"{m:5d} {rss // 1024:5d} {thr:3d} {fds:3d} {(t - prev) / 60:5.0f}% {temp:4d}C {s['stats']['flows']:8d} {c.get('flows_dropped', 0):8d} {c.get('kernel_drops', 0):9d} {c.get('pending_flows', 0):7d}", flush=True)
            prev = t
        print(f"soak summary: RSS {min(r[0] for r in rows)}-{max(r[0] for r in rows)} MB, threads {set(r[1] for r in rows)}, fds {set(r[2] for r in rows)}, "
              f"CPU {min(r[3] for r in rows):.0f}-{max(r[3] for r in rows):.0f}%")
finally:
    board("sudo pkill -f '[l]oadgen'; for i in 1 9 11 12 13 14 15 16 17; do sudo ip addr del 203.0.113.$i/32 dev lo; done")
    board("sudo pkill -f '[c]loudboot.agent run'; sudo pkill -f '[c]loudily-agent run'")
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H)
    print("\ncleaned up: agent stopped, aliases removed, sharing restored")
