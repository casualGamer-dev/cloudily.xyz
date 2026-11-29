"""Layer 7 detection from web logs, end to end: a real nginx writes its access log; the Rust agent (real firewall) reads it and blocks the attackers.

    python tests/live/l7_logs.py          (needs the local backend rebuilt from this tree and the musl agent binary)

nginx runs INSIDE the agent's network namespace, so the nftables rule the agent adds is the one that actually stands between the attackers and nginx.
Attackers (separate containers, separate addresses): SQL injection + traversal, a probe-path scanner, a login brute force, 404 probing, a scanner User-Agent.
A normal client browses, hits a few 404s and one wrong password and must never be blocked. Also run in approve mode: proposals wait, a person approves.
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
USER = {"X-Dev-User": f"l7-{uuid.uuid4().hex[:6]}"}
NET, T, WEB = "l7-net", "l7-agent", "l7-nginx"
ATT = {"sqli": "l7-a1", "scan": "l7-a2", "login": "l7-a3", "probe": "l7-a4", "ua": "l7-a5", "approve": "l7-a6"}
NORMAL = "l7-normal"
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail}]" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def api(method, path, **kw):
    return requests.request(method, API + path, headers=USER, timeout=30, **kw)


def until(fn, secs=30):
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
import sys, time, urllib.request, urllib.error
host, kind = sys.argv[1], sys.argv[2]
def get(path, ua="Mozilla/5.0 (X11; Linux) Firefox/130", timeout=2):
    try:
        return urllib.request.urlopen(urllib.request.Request("http://%s%s" % (host, path), headers={"User-Agent": ua}), timeout=timeout).status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None
out = []
if kind == "sqli":
    out += [get("/p?id=1%20union%20select%20password%20from%20users"), get("/download?f=../../etc/passwd")]
elif kind == "scan":
    out += [get(p) for p in ("/.env", "/.git/config", "/phpmyadmin/", "/wp-login.php")]
elif kind == "login":
    out += [get("/api/login") for _ in range(14)]
elif kind == "probe":
    out += [get("/nothing-%d" % i) for i in range(30)]
elif kind == "ua":
    out += [get("/", ua="sqlmap/1.7.2#stable")]
elif kind == "normal":
    for i in range(40):
        out.append(get("/" if i % 4 else "/missing-%d.png" % i)); time.sleep(0.05)
    out.append(get("/api/login"))
elif kind == "after":
    out += [get("/", timeout=3)]
print(out)
"""


def run(container, kind):
    return sh("docker", "exec", container, "python3", "-c", CLIENT, addr(T), kind).stdout.strip()


for c in [T, WEB, NORMAL, *ATT.values()]:
    sh("docker", "rm", "-f", c)
sh("docker", "volume", "rm", "l7-data", "l7-logs"); sh("docker", "network", "rm", NET)
# private ranges are on the agent's built-in allowlist (never acted on), so the test network uses a public-looking one
sh("docker", "network", "create", "--subnet", "198.18.8.0/24", NET)
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=off", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", "CLOUDILY_LOGS=/logs/access.log"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "l7-data:/data", "-v", "l7-logs:/logs", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "l7-node")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", T, "--network", NET, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "sh", IMG,
   "-c", "touch /logs/access.log && exec /cloudily-agent run")
CONF = ("server { listen 80; access_log /logs/access.log combined; root /usr/share/nginx/html; "
        "location = /api/login { return 401; } location / { try_files $uri $uri/ =404; } }")
sh("docker", "run", "-d", "--name", WEB, "--network", f"container:{T}", "-v", "l7-logs:/logs", "--entrypoint", "sh", "nginx:alpine",
   "-c", f"printf '%s' '{CONF}' > /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'")
for c in [NORMAL, *ATT.values()]:
    sh("docker", "run", "-d", "--name", c, "--network", NET, "--entrypoint", "sleep", IMG, "3600")
node = until(lambda: next((n for n in api("GET", "/v1/nodes").json() if n["name"] == "l7-node" and n["online"]), None), 60)
assert node, "agent did not come online"
nid = node["id"]
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "auto"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "auto", 30)
time.sleep(3)
check("nginx answers through the agent's namespace", run(NORMAL, "after").startswith("[200"), run(NORMAL, "after"))

# ---- auto mode: each attack ends in a kernel block
for kind in ("sqli", "scan", "login", "probe", "ua"):
    c = ATT[kind]
    run(c, kind)
    ip = addr(c)
    check(f"{kind}: the attacker's address reaches the kernel blocklist", bool(until(lambda: ip in blocked(), 25)), str(blocked()))
    check(f"{kind}: its next request goes nowhere", run(c, "after") == "[None]", run(c, "after"))
    rules = [x for x in api("GET", f"/v1/rules?node_id={nid}").json() if x["target"] == ip]
    check(f"{kind}: the dashboard lists it with its reason", bool(rules) and rules[0]["source"].startswith("log:") and rules[0]["state"] == "active", str(rules))

# ---- a normal user is never blocked
out = run(NORMAL, "normal")
nip = addr(NORMAL)
time.sleep(3)
check("normal browsing, a few 404s and one wrong password: not blocked", nip not in blocked() and run(NORMAL, "after").startswith("[200"), f"{out[:80]} {blocked()}")

# ---- approve mode: a proposal waits for a person
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "approve"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "approve", 30)
time.sleep(3)
c, ip = ATT["approve"], addr(ATT["approve"])
run(c, "sqli")
pend = until(lambda: [x for x in api("GET", f"/v1/rules?node_id={nid}&state=pending").json() if x["target"] == ip], 25)
check("approve mode: the web attack becomes a pending proposal", bool(pend) and pend[0]["source"] == "log:injection", str(pend))
time.sleep(3)
check("approve mode: nothing is blocked while it waits", ip not in blocked() and run(c, "after").startswith("[200"))
api("POST", f"/v1/rules/{pend[0]['id']}/action", json={"action": "approve"})
check("approve mode: approving blocks it", bool(until(lambda: ip in blocked(), 25)), str(blocked()))

st = api("GET", f"/v1/nodes/{nid}").json()["status"]
check("telemetry reports log lines and detections", st.get("l7", {}).get("lines", 0) > 60 and st.get("l7", {}).get("detections", 0) >= 6, str(st.get("l7")))
bad = [l for l in sh("docker", "logs", T).stderr.splitlines() if "panicked" in l]
check("no panics", not bad)
if "--keep" not in sys.argv:
    for c in [T, WEB, NORMAL, *ATT.values()]:
        sh("docker", "rm", "-f", c)
    sh("docker", "volume", "rm", "l7-data", "l7-logs"); sh("docker", "network", "rm", NET)
print("\nL7 LOG DETECTION TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
