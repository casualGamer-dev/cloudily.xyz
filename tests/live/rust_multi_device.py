"""Four RUST agents (own container, own firewall each) against the real local backend and Stellar testnet: enforcement ON for a/b/c and OFF for d (control).
Node a reports an attack; peers b, c, d must learn it from the chain; b and c must block it in their kernel, d must not.

Needs: the local stack up (docker compose -f docker-compose.local.yml up -d), CLOUDBOOT_CONTRACT in the environment, the cloudboot-ai-aggregator image
(it only supplies nft / iptables), and a static build: cd agent-rs && cargo build --release --target x86_64-unknown-linux-musl
Env: CLOUDILY_API (default http://127.0.0.1:9000; must be reachable from containers, e.g. the LAN address of this machine).
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
IMG = os.environ.get("TOOLS_IMAGE", "cloudboot-ai-aggregator:latest")
BIN = Path(os.environ.get("RUST_AGENT", ROOT / "agent-rs/target/x86_64-unknown-linux-musl/release/cloudily-agent"))
MODELS = ROOT / "models"
RID = int(time.time())
H = lambda u: {"X-Dev-User": f"{u}-{RID}"}
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)

nodes = {"a": "acme", "b": "globex", "c": "globex", "d": "globex"}
enforce = {"a": True, "b": True, "c": True, "d": False}
sh("docker", "network", "rm", "rdevnet")
sh("docker", "network", "create", "rdevnet")
for u in ("acme", "globex"):
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H(u)).raise_for_status()

env = {"CLOUDBOOT_HOME": "/data", "CLOUDBOOT_MODELS": "/models", "SENSOR": "replay", "POLL_SEC": "2", "CONFIG_SEC": "2", "TELEMETRY_SEC": "2", "PUBLISH_DELAY_SEC": "1"}
denv = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
mounts = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", f"{MODELS}:/models:ro"]
ids = {}
for n, u in nodes.items():
    sh("docker", "rm", "-f", f"rdev-{n}"); sh("docker", "volume", "rm", f"rdev-{n}")
    tok = requests.post(API + "/v1/enrollment-tokens", headers=H(u)).json()["token"]
    r = sh("docker", "run", "--rm", "-v", f"rdev-{n}:/data", *mounts, *denv, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", API, "--name", n)
    assert r.returncode == 0, r.stderr or r.stdout
    sh("docker", "run", "-d", "--name", f"rdev-{n}", "--network", "rdevnet", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--memory", "200m",
       "-v", f"rdev-{n}:/data", *mounts, *denv, "--entrypoint", "/cloudily-agent", IMG, "run")
    ids[n] = next(x["id"] for x in requests.get(API + "/v1/nodes", headers=H(u)).json() if x["name"] == n)
    requests.patch(f"{API}/v1/nodes/{ids[n]}/config", json={"min_confirmations": 1, "enforce": enforce[n]}, headers=H(u)).raise_for_status()
print("started 4 Rust agents:", {n: sh("docker", "inspect", "-f", "{{.NetworkSettings.Networks.rdevnet.IPAddress}}", f"rdev-{n}").stdout.strip() for n in nodes})

t = time.time()
while time.time() - t < 120:
    st = {n: requests.get(f"{API}/v1/nodes/{ids[n]}", headers=H(u)).json() for n, u in nodes.items()}
    if all(s["online"] and s["status"].get("mode") for s in st.values()):
        break
    time.sleep(3)
print("online:", {n: s["online"] for n, s in st.items()}, "| mode:", {n: s["status"].get("mode") for n, s in st.items()},
      "| agent:", st["a"]["status"].get("agent_version"))

requests.post(f"{API}/v1/nodes/{ids['a']}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 50}}, headers=H("acme")).raise_for_status()
t = time.time()
while time.time() - t < 240:
    st = {n: requests.get(f"{API}/v1/nodes/{ids[n]}", headers=H(u)).json()["status"] for n, u in nodes.items()}
    if st["a"].get("stats", {}).get("published") and all(st[n].get("stats", {}).get("learned") for n in "bcd"):
        break
    time.sleep(3)
print("a published:", st["a"].get("stats", {}).get("published"), "| fees:", st["a"].get("chain", {}).get("fees_stroops", 0) / 1e7, "XLM",
      "| learned:", {n: st[n].get("stats", {}).get("learned") for n in "bcd"},
      "| model updates:", {n: st[n].get("stats", {}).get("model_updates") for n in "abcd"})

time.sleep(5)
ok = True
for n in nodes:
    out = sh("docker", "exec", f"rdev-{n}", "sh", "-c", "nft list set ip cloudily blocklist 2>/dev/null").stdout
    blocked = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", out)
    print(f"  {n} (enforce={enforce[n]}): {len(blocked)} blocked address(es) in the kernel")
    ok &= (len(blocked) > 0) == enforce[n]
# a LISTEN socket owned by the agent (pid 1 in its container): Docker's own DNS resolver (127.0.0.11) also listens in the container's namespace
OWNED = ("n=0; for i in $(awk 'NR>1 && $4==\"0A\" {print $10}' /proc/net/tcp /proc/net/tcp6); do "
         "n=$((n+$(ls -l /proc/1/fd 2>/dev/null | grep -c \"socket:\\[$i\\]\"))); done; echo $n")
listening = [sh("docker", "exec", f"rdev-{n}", "sh", "-c", OWNED).stdout.strip() for n in nodes]
print("listening TCP sockets per agent:", listening, "(none expected)")
ok &= all(x == "0" for x in listening)
bad = [l for n in nodes for l in sh("docker", "logs", f"rdev-{n}").stderr.splitlines() if "panicked" in l]
print("panics:", bad or "none")
ok &= not bad
ok &= bool(st["a"].get("stats", {}).get("published")) and all(st[n].get("stats", {}).get("learned") for n in "bcd")
if "--keep" not in sys.argv:
    for n in nodes:
        sh("docker", "rm", "-f", f"rdev-{n}"); sh("docker", "volume", "rm", f"rdev-{n}")
    sh("docker", "network", "rm", "rdevnet")
print("RUST MULTI-DEVICE TEST PASSED" if ok else "RUST MULTI-DEVICE TEST FAILED")
sys.exit(0 if ok else 1)
