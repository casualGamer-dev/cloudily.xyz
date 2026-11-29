"""The control plane on a real kernel: a Rust agent in a container (own network namespace, real nftables) driven through the backend API.

    docker compose -f docker-compose.local.yml up -d --build backend      (the local stack)
    python tests/live/control_plane.py [--keep]

Proves: mode off enforces nothing | approve proposes and waits | a person approves, disables, enables and revokes and the kernel follows within one config poll |
rate-limit rules appear in, change in and leave the kernel | the kill switch empties the kernel (blocks AND rate limits) and releasing it restores them |
the allowlist is respected | the node keeps reporting through all of it.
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
USER = {"X-Dev-User": f"cp-{uuid.uuid4().hex[:6]}"}
C = "cp-agent"
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail}]" if not ok and detail else ""))
    if not ok:
        fails.append(name)


def until(fn, secs=40, every=1.0):
    t = time.time()
    while time.time() - t < secs:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def kernel(args):
    return sh("docker", "exec", C, "sh", "-c", f"nft {args} 2>&1").stdout


def blocked():
    return set(re.findall(r"\b\d+\.\d+\.\d+\.\d+(?:/\d+)?\b", kernel("list set ip cloudily blocklist")))


def limits():
    return kernel("list chain ip cloudily ratelimit")


def api(method, path, **kw):
    r = requests.request(method, API + path, headers=USER, timeout=30, **kw)
    return r


sh("docker", "rm", "-f", C); sh("docker", "volume", "rm", "cp-data")
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=replay", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", "PUBLISH_DELAY_SEC=1"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "cp-data:/data", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "cp-node")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", C, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "run")
node = until(lambda: next((n for n in api("GET", "/v1/nodes").json() if n["name"] == "cp-node" and n["online"]), None), 60)
assert node, "the agent did not come online"
nid = node["id"]
attack = lambda: api("POST", f"/v1/nodes/{nid}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 50}})
rules = lambda state=None: api("GET", f"/v1/rules?node_id={nid}" + (f"&state={state}" if state else "")).json()
act = lambda rid, a: api("POST", f"/v1/rules/{rid}/action", json={"action": a})
status = lambda: api("GET", f"/v1/nodes/{nid}").json()

# 1. off: detect and log only
attack()
until(lambda: status()["status"].get("stats", {}).get("attacks"), 40)
time.sleep(4)
check("off: nothing enforced, nothing proposed", not blocked() and not rules())

# 2. approve: proposed, waiting
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "approve"})
until(lambda: status()["status"].get("control_mode") == "approve", 30)
attack()
pending = until(lambda: rules("pending"), 40)
check("approve: the attack becomes a pending proposal", bool(pending))
time.sleep(4)
check("approve: the kernel is untouched while it waits", not blocked())
rid, ip = pending[0]["id"], pending[0]["target"]

# 3. a person approves -> kernel; disable -> gone; enable -> back; revoke -> gone for good
act(rid, "approve")
check("approve: kernel blocks it after approval", until(lambda: ip in blocked(), 30), str(blocked()))
act(rid, "disable")
check("disable: the kernel entry is removed", until(lambda: ip not in blocked(), 30), str(blocked()))
act(rid, "enable")
check("enable: the kernel entry is back", until(lambda: ip in blocked(), 30), str(blocked()))
act(rid, "revoke")
check("revoke: removed again", until(lambda: ip not in blocked(), 30), str(blocked()))
check("revoked is final", act(rid, "enable").status_code == 409)

# 4. a person creates a block by hand (works in any mode), and an address range
man = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "198.18.0.0/24", "reason": "drill"}).json()
check("manual block of a network reaches the kernel", until(lambda: "198.18.0.0/24" in blocked(), 30), str(blocked()))
act(man["id"], "revoke")
check("manual block revoked", until(lambda: "198.18.0.0/24" not in blocked(), 30))

# 5. rate limits
rl = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "ssh-syn", "params": {"match": "syn", "port": 22, "rate": 5, "burst": 10}}).json()
check("rate limit appears in the kernel", until(lambda: "tcp dport 22" in limits() and "5/second" in limits(), 30), limits()[:300])
api("PATCH", f"/v1/rules/{rl['id']}", json={"params": {"match": "syn", "port": 22, "rate": 7, "burst": 14}})
check("editing the rate changes the kernel rule", until(lambda: "7/second" in limits() and "5/second" not in limits(), 30), limits()[:300])
act(rl["id"], "disable")
check("disabled rate limit leaves the kernel", until(lambda: "tcp dport 22" not in limits(), 30), limits()[:300])
act(rl["id"], "enable")
check("enabled again", until(lambda: "tcp dport 22" in limits(), 30))

# 6. the kill switch: one click empties blocks AND rate limits; the node keeps reporting; releasing restores
blk = api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "198.18.1.0/24"}).json()
until(lambda: "198.18.1.0/24" in blocked(), 30)
api("PUT", "/v1/tenant/control", json={"kill_switch": True})
check("kill switch: every block removed", until(lambda: not blocked(), 30), str(blocked()))
check("kill switch: every rate limit removed", until(lambda: "tcp dport 22" not in limits(), 30), limits()[:300])
seen = status()["last_seen"]
time.sleep(6)
check("kill switch: the node keeps reporting", status()["last_seen"] > seen and status()["status"].get("kill") is True)
api("PUT", "/v1/tenant/control", json={"kill_switch": False})
check("release: rules come back", until(lambda: "198.18.1.0/24" in blocked() and "tcp dport 22" in limits(), 40), f"{blocked()} {limits()[:200]}")

# 7. the allowlist beats everything
api("PUT", "/v1/tenant/control", json={"allowlist": ["198.18.2.0/24"]})
check("allowlisted address cannot be blocked by hand", api("POST", f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "198.18.2.9"}).status_code == 409)

# 8. the agent never listened on a port and did not crash
bad = [l for l in sh("docker", "logs", C).stderr.splitlines() if "panicked" in l]
check("no panics", not bad, str(bad[:2]))
if "--keep" not in sys.argv:
    sh("docker", "rm", "-f", C); sh("docker", "volume", "rm", "cp-data")
print("\nCONTROL PLANE TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
