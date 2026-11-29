"""Rate limits on REAL traffic: a flooding container is throttled, a normal client is not. Same test on nftables and iptables.

    python tests/live/ratelimit_traffic.py [nftables|iptables]        (needs the local backend and the musl agent binary)

Three containers on one Docker network: the TARGET (Rust agent with real firewall + an HTTP server on 8080), a FLOODER and a normal CLIENT.
Each rule is created from the dashboard API, so this also proves the whole path: dashboard -> signed rule set -> agent -> kernel -> traffic.
"""
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import requests

BACKEND = sys.argv[1] if len(sys.argv) > 1 else "nftables"
ROOT = Path(__file__).resolve().parents[2]
API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
CAPI = os.environ.get("CLOUDILY_API_FROM_CONTAINER", "http://host.docker.internal:9000")
BIN = Path(os.environ.get("RUST_AGENT", ROOT / "agent-rs/target/x86_64-unknown-linux-musl/release/cloudily-agent"))
IMG = os.environ.get("TOOLS_IMAGE", "cloudboot-ai-aggregator:latest")
USER = {"X-Dev-User": f"rl-{uuid.uuid4().hex[:6]}"}
NET, T, F, N = "rl-net", "rl-target", "rl-flooder", "rl-client"
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail}]" if detail else ""))
    if not ok:
        fails.append(name)


def api(method, path, **kw):
    return requests.request(method, API + path, headers=USER, timeout=30, **kw)


def until(fn, secs=40):
    t = time.time()
    while time.time() - t < secs:
        if fn():
            return True
        time.sleep(1)
    return bool(fn())


for c in (T, F, N):
    sh("docker", "rm", "-f", c)
sh("docker", "volume", "rm", "rl-data"); sh("docker", "network", "rm", NET); sh("docker", "network", "create", NET)
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=off", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", f"CLOUDILY_FIREWALL={BACKEND}"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "rl-data:/data", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "rl-node")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", T, "--network", NET, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "run")
for c in (F, N):
    sh("docker", "run", "-d", "--name", c, "--network", NET, "--cap-add", "NET_RAW", "--entrypoint", "sleep", IMG, "3600")
sh("docker", "exec", "-d", T, "python3", "-m", "http.server", "8080")
node = None
until(lambda: (n := next((n for n in api("GET", "/v1/nodes").json() if n["name"] == "rl-node" and n["online"]), None)) and (globals().update(node=n) or True), 60)
nid = node["id"]
ip = sh("docker", "inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{NET}").IPAddress}}}}', T).stdout.strip()
assert ip, "no address for the target container"
time.sleep(2)

CONNECT = """
import socket, sys, time, threading
host, secs, nthreads = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
ok = [0] * nthreads
end = time.time() + secs
def work(i):
    while time.time() < end:
        s = socket.socket(); s.settimeout(0.25)
        try:
            s.connect((host, 8080)); ok[i] += 1
        except Exception:
            pass
        s.close()
ts = [threading.Thread(target=work, args=(i,)) for i in range(nthreads)]
[t.start() for t in ts]; [t.join() for t in ts]
print(sum(ok))
"""
HOLD = """
import socket, sys
host, n = sys.argv[1], int(sys.argv[2])
socks = []
for _ in range(n):
    s = socket.socket(); s.settimeout(0.3)
    try:
        s.connect((host, 8080)); socks.append(s)
    except Exception:
        pass
print(len(socks))
"""
UDP_SERVER = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9999)); s.settimeout(0.5)
n = 0; end = time.time() + float(sys.argv[1])
while time.time() < end:
    try:
        s.recvfrom(100); n += 1
    except Exception:
        pass
open("/tmp/udp_count", "w").write(str(n))
"""
UDP_SEND = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
n, gap = int(sys.argv[2]), float(sys.argv[3])
for _ in range(n):
    s.sendto(b"x" * 20, (sys.argv[1], 9999))
    if gap: time.sleep(gap)
"""
PING = """
import socket, struct, sys, time
host, n, gap = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 0xFFFF); t += t >> 16; return ~t & 0xFFFF
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.settimeout(0.01)
got = 0
for i in range(n):
    h = struct.pack("!BBHHH", 8, 0, 0, 0x4242, i); h = struct.pack("!BBHHH", 8, 0, csum(h + b"y" * 16), 0x4242, i)
    s.sendto(h + b"y" * 16, (host, 0))
    end = time.time() + gap
    while time.time() < end:
        try:
            d, _ = s.recvfrom(200)
            if d[20] == 0 and struct.unpack("!H", d[24:26])[0] == 0x4242: got += 1
        except Exception:
            pass
end = time.time() + 1.5
while time.time() < end:
    try:
        d, _ = s.recvfrom(200)
        if d[20] == 0 and struct.unpack("!H", d[24:26])[0] == 0x4242: got += 1
    except Exception:
        pass
print(got)
"""


def connects(container, secs=3, threads=16):
    return int(sh("docker", "exec", container, "python3", "-c", CONNECT, ip, str(secs), str(threads)).stdout.strip() or 0)


def udp_received(container, count, gap):
    sh("docker", "exec", "-d", T, "python3", "-c", UDP_SERVER, "8")
    time.sleep(1)
    sh("docker", "exec", container, "python3", "-c", UDP_SEND, ip, str(count), str(gap))
    time.sleep(8)
    return int(sh("docker", "exec", T, "cat", "/tmp/udp_count").stdout.strip() or 0)


def echo_replies(container, count, gap):
    return int(sh("docker", "exec", container, "python3", "-c", PING, ip, str(count), str(gap)).stdout.strip() or 0)


# ---- before any rule: both reach the server freely
base_f = connects(F)
check(f"[{BACKEND}] baseline: the flooder connects freely", base_f > 300, f"{base_f} connects in 3 s")

# ---- SYN / new-connection rate limit on port 8080, created from the dashboard
rl = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "web-syn", "params": {"match": "syn", "port": 8080, "rate": 10, "burst": 10}}).json()
time.sleep(6)
lim_f = connects(F)
check(f"[{BACKEND}] SYN limit throttles the flooder", lim_f < base_f * 0.2, f"{base_f} -> {lim_f} connects in 3 s (limit 10/s, burst 10)")
slow = 0
for _ in range(5):
    slow += int(sh("docker", "exec", N, "python3", "-c", CONNECT, ip, "1", "1").stdout.strip() or 0) > 0
    time.sleep(0.5)
check(f"[{BACKEND}] a normal client is not affected", slow == 5, f"{slow}/5 one-second sessions got through")
api("POST", f"/v1/rules/{rl['id']}/action", json={"action": "revoke"})
time.sleep(6)
back_f = connects(F)
check(f"[{BACKEND}] revoking the limit restores full speed", back_f > base_f * 0.5, f"{back_f} connects in 3 s")

# ---- UDP rate limit
udp0 = udp_received(F, 3000, 0)
ur = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "udp-cap", "params": {"match": "udp", "port": 9999, "rate": 50, "burst": 50}}).json()
time.sleep(6)
udp1 = udp_received(F, 3000, 0)
udp_n = udp_received(N, 5, 0.3)
check(f"[{BACKEND}] UDP limit cuts a datagram flood", udp0 > 1500 and udp1 < udp0 * 0.2, f"{udp0} -> {udp1} of 3000 received (limit 50/s)")
check(f"[{BACKEND}] slow UDP from a normal client still arrives", udp_n == 5, f"{udp_n}/5")
api("POST", f"/v1/rules/{ur['id']}/action", json={"action": "revoke"})

# ---- ICMP rate limit
ping0 = echo_replies(F, 300, 0.003)
ic = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "icmp-cap", "params": {"match": "icmp", "rate": 10, "burst": 10}}).json()
time.sleep(6)
ping1 = echo_replies(F, 300, 0.003)
ping_n = echo_replies(N, 3, 0.5)
check(f"[{BACKEND}] ICMP limit drops an echo flood", ping0 > 150 and ping1 < ping0 * 0.3, f"{ping0} -> {ping1} of 300 answered (limit 10/s)")
check(f"[{BACKEND}] slow pings from a normal client still work", ping_n == 3, f"{ping_n}/3")
api("POST", f"/v1/rules/{ic['id']}/action", json={"action": "revoke"})

# ---- concurrent-connection ceiling
held0 = int(sh("docker", "exec", F, "python3", "-c", HOLD, ip, "200").stdout.strip() or 0)
check(f"[{BACKEND}] baseline: the flooder can hold many connections", held0 > 150, f"{held0} of 200")
cl = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "conn-cap", "params": {"match": "conn", "port": 8080, "max": 30}}).json()
time.sleep(6)
held = int(sh("docker", "exec", F, "python3", "-c", HOLD, ip, "200").stdout.strip() or 0)
check(f"[{BACKEND}] connection ceiling holds the flooder near the limit", held <= 45, f"{held} of 200 concurrent connections held (limit 30)")
api("POST", f"/v1/rules/{cl['id']}/action", json={"action": "revoke"})

# ---- kill switch removes limits while a flood is going on
api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "web-syn2", "params": {"match": "syn", "port": 8080, "rate": 20, "burst": 20}})
time.sleep(6)
api("PUT", "/v1/tenant/control", json={"kill_switch": True})
time.sleep(6)
freed = connects(F)
check(f"[{BACKEND}] the kill switch lifts every limit", freed > base_f * 0.5, f"{freed} connects in 3 s")
bad = [l for l in sh("docker", "logs", T).stderr.splitlines() if "panicked" in l]
check(f"[{BACKEND}] no panics", not bad)
for c in (T, F, N):
    sh("docker", "rm", "-f", c)
sh("docker", "volume", "rm", "rl-data"); sh("docker", "network", "rm", NET)
print(f"\nRATE-LIMIT TRAFFIC TEST ({BACKEND}) PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
