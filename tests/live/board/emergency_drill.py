"""Emergency drill: ONE kill-switch click must empty the firewall of every node in the tenant (the Uno Q under systemd AND a container), the nodes must keep
reporting, and releasing must bring every rule back. Measures how long each step takes.

Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD, BOARD_DEV_USER (dashboard user owning the installed board node, default board-install),
       CLOUDILY_API (default http://127.0.0.1:9000), the musl agent binary (dist/cloudily-agent-x86_64) for the container node.
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import paramiko
import requests

API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
CAPI = os.environ.get("CLOUDILY_API_FROM_CONTAINER", "http://host.docker.internal:9000")
ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("RUST_AGENT", ROOT / "dist/cloudily-agent-x86_64"))
IMG = os.environ.get("TOOLS_IMAGE", "cloudboot-ai-aggregator:latest")
USER = {"X-Dev-User": os.environ.get("BOARD_DEV_USER", "board-install")}
C = "drill-pc"
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
fails = []

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(os.environ["BOARD_HOST"], username=os.environ["BOARD_USER"], password=os.environ["BOARD_PASSWORD"], timeout=15)


def board(cmd):
    _, o, e = ssh.exec_command(f"echo '{os.environ['BOARD_PASSWORD']}' | sudo -S -p '' sh -c \"{cmd}\"", timeout=60)
    return o.read().decode() + e.read().decode()


def api(method, path, **kw):
    return requests.request(method, API + path, headers=USER, timeout=30, **kw)


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail}]" if detail else ""))
    if not ok:
        fails.append(name)


def until(fn, secs=60):
    t = time.time()
    while time.time() - t < secs:
        if fn():
            return time.time() - t
        time.sleep(0.5)
    return None


def kernel_board():
    return board("nft list set ip cloudily blocklist 2>&1; nft list chain ip cloudily ratelimit 2>&1")


def kernel_pc():
    return sh("docker", "exec", C, "sh", "-c", "nft list set ip cloudily blocklist 2>&1; nft list chain ip cloudily ratelimit 2>&1").stdout


def watch(checks, secs=90):
    """Poll several conditions together; returns {name: seconds until true (from now) or None}."""
    t, done = time.time(), {}
    while time.time() - t < secs and len(done) < len(checks):
        for k, fn in checks.items():
            if k not in done and fn():
                done[k] = round(time.time() - t, 1)
        time.sleep(0.5)
    return {k: done.get(k) for k in checks}


has = lambda text: "198.18.5.0/24" in text and "tcp dport 8080" in text
empty = lambda text: "198.18.5.0/24" not in text and "tcp dport 8080" not in text

board_node = next(n for n in api("GET", "/v1/nodes").json() if n["online"] and not n["revoked"] and n["name"] == "uno-q-systemd")
sh("docker", "rm", "-f", C); sh("docker", "volume", "rm", "drill-data")
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=off", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "drill-data:/data", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "drill-pc")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", C, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "run")
t = time.time()
pc = None
while time.time() - t < 60 and not pc:
    pc = next((n for n in sorted(api("GET", "/v1/nodes").json(), key=lambda n: -n["created"]) if n["name"] == "drill-pc" and n["online"]), None)   # newest: a previous run may still look online
    time.sleep(1)
assert pc, "container node did not come online"
nodes = {"board": board_node["id"], "pc": pc["id"]}
for nid in nodes.values():
    api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "auto"})
    api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "198.18.5.0/24", "reason": "drill"})
    api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "drill-syn", "params": {"match": "syn", "port": 8080, "rate": 5, "burst": 10}})
w = watch({"board": lambda: has(kernel_board()), "pc": lambda: has(kernel_pc())})
check("before: both kernels hold the block and the rate limit", all(v is not None for v in w.values()), str(w))
if w["pc"] is None:
    print("--- container log ---")
    print(*sh("docker", "logs", C).stderr.splitlines()[-12:], sep="\n")
    print("--- container kernel ---")
    print(kernel_pc()[:400])

# ---- the emergency: one click
seen = {k: api("GET", f"/v1/nodes/{n}").json()["last_seen"] for k, n in nodes.items()}
api("PUT", "/v1/tenant/control", json={"kill_switch": True})
w = watch({"board": lambda: empty(kernel_board()), "pc": lambda: empty(kernel_pc())})
check("kill switch: the Uno Q firewall is empty", w["board"] is not None, f"{w['board']} s after the click")
check("kill switch: the container firewall is empty", w["pc"] is not None, f"{w['pc']} s after the click")
w2 = watch({k: (lambda n=n: api("GET", f"/v1/nodes/{n}").json()["status"].get("kill") is True) for k, n in nodes.items()}, 40)
now_nodes = {k: api("GET", f"/v1/nodes/{n}").json() for k, n in nodes.items()}
check("kill switch: both nodes keep reporting and show it", all(v is not None for v in w2.values()) and all(now_nodes[k]["last_seen"] > seen[k] for k in nodes), str(w2))

# ---- release: everything comes back
api("PUT", "/v1/tenant/control", json={"kill_switch": False})
w = watch({"board": lambda: has(kernel_board()), "pc": lambda: has(kernel_pc())})
check("release: the Uno Q rules are back", w["board"] is not None, f"{w['board']} s after the release")
check("release: the container rules are back", w["pc"] is not None, f"{w['pc']} s after the release")

# ---- clean up
for nid in nodes.values():
    for rule in api("GET", f"/v1/rules?node_id={nid}").json():
        if rule["state"] in ("active", "disabled"):
            api("POST", f"/v1/rules/{rule['id']}/action", json={"action": "revoke"})
    api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "off"})
w = watch({"board": lambda: empty(kernel_board())})
check("cleanup: the Uno Q firewall is empty again", w["board"] is not None, str(w))
sh("docker", "rm", "-f", C); sh("docker", "volume", "rm", "drill-data")
print("\nEMERGENCY DRILL PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
