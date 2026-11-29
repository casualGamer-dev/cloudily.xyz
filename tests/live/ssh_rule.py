"""The SSH brute-force rule, end to end: a REAL sshd writes its real log, attackers guess passwords with a real SSH client library (paramiko),
and the Rust agent (real firewall) reads that log and blocks them.

    python tests/live/ssh_rule.py          (needs Docker, the local backend and the musl agent binary; downloads openssh-server and paramiko inside containers)

sshd runs INSIDE the agent's network namespace, so the nftables rule the agent adds is the one that actually stands between the attackers and sshd.
Checks: a guesser is blocked and its next connection goes nowhere | a normal user is untouched | an administrator who mistypes three times and then logs in
is NOT blocked, even with more typos afterwards | approve mode proposes and waits for a person | the dashboard lists the rule with its reason.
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
USER = {"X-Dev-User": f"ssh-{uuid.uuid4().hex[:6]}"}
NET, T, SSHD = "ssh-net", "ssh-agent", "ssh-sshd"
ATT = {"guess": "ssh-a1", "admin": "ssh-a2", "approve": "ssh-a3", "normal": "ssh-a4"}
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
import socket, sys
import paramiko
host, mode = sys.argv[1], sys.argv[2]
def attempt(user, password):
    c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(host, 22, user, password, timeout=6, banner_timeout=6, auth_timeout=6, look_for_keys=False, allow_agent=False)
        _, o, _ = c.exec_command("echo hello"); out = o.read().decode().strip(); c.close(); return "ok:" + out
    except paramiko.AuthenticationException:
        return "denied"
    except Exception as e:
        return "error:" + type(e).__name__
if mode == "guess":                      # a password guesser: unknown users, wrong passwords
    print([attempt(u, "password123") for u in ("admin", "root", "test", "oracle", "ubuntu", "postgres", "user", "git")])
elif mode == "admin":                    # a real user with a typo habit: three wrong, then the right one, then more typos later
    r = [attempt("alice", "wrong1"), attempt("alice", "wrong2"), attempt("alice", "wrong3"), attempt("alice", "correct-horse-battery")]
    r += [attempt("alice", "typo4"), attempt("alice", "typo5"), attempt("alice", "typo6"), attempt("alice", "typo7")]
    print(r)
elif mode == "normal":
    print([attempt("alice", "correct-horse-battery")])
elif mode == "reach":
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((host, 22)); print("reachable")
    except Exception:
        print("unreachable")
"""


def run(container, mode):
    return sh("docker", "exec", container, "python3", "-c", CLIENT, addr(T), mode).stdout.strip()


for c in [T, SSHD, *ATT.values()]:
    sh("docker", "rm", "-f", c)
sh("docker", "volume", "rm", "ssh-data", "ssh-logs")
sh("docker", "network", "rm", NET)
sh("docker", "network", "create", "--subnet", "198.18.9.0/24", NET)      # private ranges are on the agent's built-in allowlist, so the test network is a public-looking one
tok = api("POST", "/v1/enrollment-tokens").json()["token"]
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=off", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", "CLOUDILY_LOGS=/logs/auth.log"]
mnt = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "ssh-data:/data", "-v", "ssh-logs:/logs", "--add-host=host.docker.internal:host-gateway"]
r = sh("docker", "run", "--rm", *mnt, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "ssh-node")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", T, "--network", NET, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *mnt, *env, "--entrypoint", "sh", IMG, "-c", "touch /logs/auth.log && exec /cloudily-agent run")
sh("docker", "run", "-d", "--name", SSHD, "--network", f"container:{T}", "-v", "ssh-logs:/logs", "--entrypoint", "sh", "debian:stable-slim", "-c",
   "apt-get update -qq >/dev/null && apt-get install -y -qq openssh-server >/dev/null 2>&1 && mkdir -p /run/sshd && useradd -m alice && echo 'alice:correct-horse-battery' | chpasswd "
   "&& exec /usr/sbin/sshd -D -e -E /logs/auth.log -o PasswordAuthentication=yes -o UsePAM=yes")
for c in ATT.values():
    sh("docker", "run", "-d", "--name", c, "--network", NET, "--entrypoint", "sleep", IMG, "3600")
    sh("docker", "exec", c, "pip", "install", "-q", "paramiko")
node = until(lambda: next((n for n in api("GET", "/v1/nodes").json() if n["name"] == "ssh-node" and n["online"]), None), 60)
assert node, "agent did not come online"
nid = node["id"]
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "auto"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "auto", 30)
up = until(lambda: run(ATT["normal"], "reach") == "reachable" and sh("docker", "exec", T, "sh", "-c", "wc -c < /logs/auth.log").stdout.strip() not in ("", "0") or run(ATT["normal"], "reach") == "reachable", 180)
check("a real sshd is running and reachable through the agent's namespace", up and run(ATT["normal"], "reach") == "reachable")
print("   sshd's own log, first lines:", sh("docker", "exec", T, "sh", "-c", "head -3 /logs/auth.log").stdout.strip().replace("\n", " | ")[:260])

# ---- 1. a password guesser (8 unknown users) is blocked, then cut off
ip = addr(ATT["guess"])
out = run(ATT["guess"], "guess")
check("the guesser's attempts were refused by sshd (real failed logins)", out.count("denied") >= 5, out)
check("the guesser's address reaches the kernel blocklist", bool(until(lambda: ip in blocked(), 40)), str(blocked()))
check("its next connection goes nowhere", run(ATT["guess"], "reach") == "unreachable")
rules = [x for x in api("GET", f"/v1/rules?node_id={nid}").json() if x["target"] == ip]
check("the node reports the detection per rule (what the node page shows)", bool(until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("l7", {}).get("by_rule", {}).get("ssh-bruteforce", 0) >= 1, 20)), api("GET", f"/v1/nodes/{nid}").json()["status"].get("l7"))
check("the dashboard lists it with its reason", bool(rules) and rules[0]["source"] == "log:ssh-bruteforce" and "failed SSH logins" in rules[0]["reason"], str(rules))

# ---- 2. a normal user and an administrator who mistypes are not touched
nip = addr(ATT["normal"])
out = run(ATT["normal"], "normal")
time.sleep(4)
check("a normal user logs in and runs a command", "ok:hello" in out, out)
check("a normal user is not blocked", nip not in blocked() and run(ATT["normal"], "reach") == "reachable")
aip = addr(ATT["admin"])
out = run(ATT["admin"], "admin")
time.sleep(6)
check("the administrator got in after three typos (and denied on the later ones)", "ok:hello" in out and out.count("denied") >= 6, out)
check("the administrator is NOT blocked, even with more typos after logging in", aip not in blocked() and run(ATT["admin"], "reach") == "reachable", f"{out} {blocked()}")

# ---- 3. approve mode: a proposal waits for a person
api("PATCH", f"/v1/nodes/{nid}/config", json={"mode": "approve"})
until(lambda: api("GET", f"/v1/nodes/{nid}").json()["status"].get("control_mode") == "approve", 30)
time.sleep(3)
pip_ = addr(ATT["approve"])
run(ATT["approve"], "guess")
pend = until(lambda: [x for x in api("GET", f"/v1/rules?node_id={nid}&state=pending").json() if x["target"] == pip_], 40)
check("approve mode: the guesser becomes a pending proposal", bool(pend) and pend[0]["source"] == "log:ssh-bruteforce", str(pend))
time.sleep(3)
check("approve mode: nothing is blocked while it waits", pip_ not in blocked() and run(ATT["approve"], "reach") == "reachable")
api("POST", f"/v1/rules/{pend[0]['id']}/action", json={"action": "approve"})
check("approve mode: approving blocks it", bool(until(lambda: pip_ in blocked(), 30)), str(blocked()))

bad = [l for l in sh("docker", "logs", T).stderr.splitlines() if "panicked" in l]
check("no panics", not bad, bad[:2])
if "--keep" not in sys.argv:
    for c in [T, SSHD, *ATT.values()]:
        sh("docker", "rm", "-f", c)
    sh("docker", "volume", "rm", "ssh-data", "ssh-logs")
    sh("docker", "network", "rm", NET)
print("\nSSH RULE TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
