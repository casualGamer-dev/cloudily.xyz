"""The flow-based scan rules, end to end with real packets: a port scanner and a SYN scanner are blocked, an ordinary client is not.

    python tests/live/scan_rule.py          (needs Docker, the local backend and the musl agent binary)

The agent (real firewall) sits in its own network namespace with an HTTP server on port 80. The port scanner connects to 25 different ports (closed ones answer with a reset:
answered, but many ports); the SYN scanner knocks on a port whose packets the host drops (nothing ever answers: unanswered connection attempts). The normal client
fetches pages, and also touches one closed port now and then. The rules read the flows the sensor builds, no model and no logs involved.
"""
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
CAPI = os.environ.get("CLOUDILY_API_FROM_CONTAINER", "http://host.docker.internal:9000")
BIN = Path(os.environ.get("RUST_AGENT", ROOT / "agent-rs/target/x86_64-unknown-linux-musl/release/cloudily-agent"))
IMG = os.environ.get("TOOLS_IMAGE", "cloudboot-ai-aggregator:latest")
USER = {"X-Dev-User": f"scan-{uuid.uuid4().hex[:6]}"}
NET, T = "scan-net", "scan-agent"
ATT = {"ports": "scan-a1", "syn": "scan-a2", "normal": "scan-a3", "approve": "scan-a4", "off": "scan-a5", "on": "scan-a6"}
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{str(detail)[:300]}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def api(method, path, **kw):
    return requests.request(method, API + path, headers=USER, timeout=30, **kw)


def until(fn, secs=40):
    t = time.time()
    while time.time() - t < secs:
        v = fn()
        if v:
            return v
        time.sleep(1)
    return fn()


def addr(c):
    return sh("docker", "inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{NET}").IPAddress}}}}', c).stdout.strip()


def blocked():
    return set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", sh("docker", "exec", T, "sh", "-c", "nft list set ip cloudily blocklist 2>&1").stdout))


CLIENT = """
import socket, sys, time, urllib.request
host, mode = sys.argv[1], sys.argv[2]
def connect(port, timeout=0.4):
    s = socket.socket(); s.settimeout(timeout)
    try:
        s.connect((host, port)); s.close(); return "open"
    except ConnectionRefusedError:
        return "refused"
    except Exception:
        return "silent"
if mode == "ports":                      # a port scan: 25 different ports, quickly
    print([connect(p) for p in range(2000, 2025)].count("refused"))
elif mode == "syn":                      # unanswered connection attempts: the host drops everything to port 3000
    print([connect(3000, 0.25) for _ in range(14)].count("silent"))
elif mode == "normal":                   # pages, and one stray knock on a closed port
    ok = 0
    for i in range(30):
        ok += urllib.request.urlopen("http://%s/" % host, timeout=3).status == 200
        if i == 10: connect(2999)
        time.sleep(0.1)
    print(ok)
elif mode == "reach":
    print(connect(80, 3))
"""


def run(container, mode):
    return sh("docker", "exec", container, "python3", "-c", CLIENT, addr(T), mode).stdout.strip()


for c in [T, *ATT.values()]:
    sh("docker", "rm", "-f", c)
sh("docker", "volume", "rm", "scan-data")
sh("docker", "network", "rm", NET)
sh("docker", "network", "create", "--subnet", "198.18.10.0/24", NET)        # a public-looking range: private ones are on the agent's built-in allowlist
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=capture", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "scan-data:/data", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "scan-node")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", T, "--network", NET, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "sh", IMG, "-c",
   "iptables -A INPUT -p tcp --dport 3000 -j DROP; mkdir -p /srv && echo hello > /srv/index.html && (cd /srv && python3 -m http.server 80 >/dev/null 2>&1 &) ; exec /cloudily-agent run")
for c in ATT.values():
    sh("docker", "run", "-d", "--name", c, "--network", NET, "--entrypoint", "sleep", IMG, "3600")
node = until(lambda: next((n for n in api("GET", "/v1/nodes").json() if n["name"] == "scan-node" and n["online"]), None), 60)
assert node, "agent did not come online"
nid = node["id"]
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "auto"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "auto", 30)
time.sleep(4)
check("the agent captures and the web server answers", run(ATT["normal"], "reach") == "open", run(ATT["normal"], "reach"))

# ---- 1. a port scanner (25 different ports)
ip = addr(ATT["ports"])
out = run(ATT["ports"], "ports")
check("the scan really reached closed ports (they answered with resets)", int(out or 0) >= 20, out)
check("the port scanner's address reaches the kernel blocklist", bool(until(lambda: ip in blocked(), 45)), str(blocked()))
check("its next connection goes nowhere", run(ATT["ports"], "reach") == "silent")
rules = [x for x in api("GET", f"/v1/rules?node_id={nid}").json() if x["target"] == ip]
check("the node reports the detection per rule (what the node page shows)", bool(until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("l7", {}).get("by_rule", {}).get("port-scan", 0) >= 1, 20)), api("GET", f"/v1/nodes/{nid}").json()["status"].get("l7"))
check("the dashboard lists it as a flow rule with its reason", bool(rules) and rules[0]["source"] == "flow:port-scan" and "destination ports" in rules[0]["reason"], str(rules))

# ---- 2. unanswered connection attempts on one port
sip = addr(ATT["syn"])
out = run(ATT["syn"], "syn")
check("the SYN scanner's attempts really went unanswered", int(out or 0) >= 12, out)
check("the SYN scanner's address reaches the kernel blocklist", bool(until(lambda: sip in blocked(), 45)), str(blocked()))
srules = [x for x in api("GET", f"/v1/rules?node_id={nid}").json() if x["target"] == sip]
check("the dashboard lists it as a flow rule with its reason", bool(srules) and srules[0]["source"] == "flow:syn-scan" and "unanswered" in srules[0]["reason"], str(srules))

# ---- 3. an ordinary client is not touched
nip = addr(ATT["normal"])
out = run(ATT["normal"], "normal")
time.sleep(5)
check("an ordinary client fetches its pages", out == "30", out)
check("an ordinary client (with one stray knock on a closed port) is not blocked", nip not in blocked() and run(ATT["normal"], "reach") == "open", str(blocked()))

# ---- 4. approve mode: proposed, not enforced
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "approve"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "approve", 30)
time.sleep(3)
pip_ = addr(ATT["approve"])
run(ATT["approve"], "ports")
pend = until(lambda: [x for x in api("GET", f"/v1/rules?node_id={nid}&state=pending").json() if x["target"] == pip_], 45)
check("approve mode: the scanner becomes a pending proposal", bool(pend) and pend[0]["source"] == "flow:port-scan", str(pend))
time.sleep(3)
check("approve mode: nothing is blocked while it waits", pip_ not in blocked() and run(ATT["approve"], "reach") == "open")

# ---- 5. one rule switched off from the dashboard: it stops acting, switching it on again restores it
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "auto", "l7": {"disabled": ["port-scan"]}})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "auto", 30)
time.sleep(4)
oip = addr(ATT["off"])
run(ATT["off"], "ports")
time.sleep(8)
check("a rule switched off does not block its scanner", oip not in blocked() and run(ATT["off"], "reach") == "open", str(blocked()))
api("PATCH", f"/v1/nodes/{nid}/config", json={"l7": {"disabled": []}})
time.sleep(4)
nip2 = addr(ATT["on"])                                       # a rule stays quiet about a source for ten minutes after it fires, so a fresh scanner
run(ATT["on"], "ports")
check("switched on again, a new scanner is blocked", bool(until(lambda: nip2 in blocked(), 45)), str(blocked()))

bad = [l for l in sh("docker", "logs", T).stderr.splitlines() if "panicked" in l]
check("no panics", not bad, bad[:2])
if "--keep" not in sys.argv:
    for c in [T, *ATT.values()]:
        sh("docker", "rm", "-f", c)
    sh("docker", "volume", "rm", "scan-data")
    sh("docker", "network", "rm", NET)
print("\nSCAN RULE TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
