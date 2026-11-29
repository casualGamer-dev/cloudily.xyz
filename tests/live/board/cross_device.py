"""Cross-device federation: a Rust agent on this PC reports an attack; the Uno Q (installed with packaging/install.sh, systemd) learns it and blocks it.

Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (passwordless sudo not required: the password is piped to sudo -S),
       CLOUDILY_API (default http://127.0.0.1:9000, reachable from the board as PUBLIC_URL), RUST_AGENT (x86_64 musl binary, default agent-rs/target/...),
       BOARD_DEV_USER (the dashboard user whose tenant owns the installed board node, default board-install).
The board node must already be installed and online (see tests/live/board/README.md).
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
ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("RUST_AGENT", ROOT / "dist/cloudily-agent-x86_64"))
BOARD_USER_DASH = os.environ.get("BOARD_DEV_USER", "board-install")
PC_USER = f"pc-{int(time.time())}"
IMG = os.environ.get("TOOLS_IMAGE", "cloudboot-ai-aggregator:latest")
CAPI = os.environ.get("CLOUDILY_API_FROM_CONTAINER", "http://host.docker.internal:9000")
H = lambda u: {"X-Dev-User": u}
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(os.environ["BOARD_HOST"], username=os.environ["BOARD_USER"], password=os.environ["BOARD_PASSWORD"], timeout=15)


def board(cmd):
    _, o, e = ssh.exec_command(f"echo '{os.environ['BOARD_PASSWORD']}' | sudo -S -p '' sh -c \"{cmd}\"", timeout=60)
    return o.read().decode() + e.read().decode()


def status(nid, user):
    return requests.get(f"{API}/v1/nodes/{nid}", headers=H(user)).json()


board_node = next(n for n in requests.get(API + "/v1/nodes", headers=H(BOARD_USER_DASH)).json() if not n["revoked"] and n["online"])
for u in (PC_USER, BOARD_USER_DASH):
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H(u)).raise_for_status()
requests.patch(f"{API}/v1/nodes/{board_node['id']}/config", json={"min_confirmations": 1, "enforce": True}, headers=H(BOARD_USER_DASH)).raise_for_status()

# the PC node: Rust agent in a container, replay sensor, enforcement off (it only reports)
sh("docker", "rm", "-f", "xdev-pc"); sh("docker", "volume", "rm", "xdev-pc")
env = ["-e", "CLOUDBOOT_HOME=/data", "-e", "SENSOR=replay", "-e", "POLL_SEC=2", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", "PUBLISH_DELAY_SEC=1"]
mounts = ["-v", f"{BIN}:/cloudily-agent:ro", "-v", "xdev-pc:/data"]
tok = requests.post(API + "/v1/enrollment-tokens", headers=H(PC_USER)).json()["token"]
r = sh("docker", "run", "--rm", "--add-host=host.docker.internal:host-gateway", *mounts, *env, "--entrypoint", "/cloudily-agent", IMG, "enroll", "--token", tok, "--backend", CAPI, "--name", "pc-reporter")
assert r.returncode == 0, r.stderr or r.stdout
sh("docker", "run", "-d", "--name", "xdev-pc", "--add-host=host.docker.internal:host-gateway", "--cap-add", "NET_RAW", "--memory", "200m", *mounts, *env, "--entrypoint", "/cloudily-agent", IMG, "run")
pc = next(n for n in requests.get(API + "/v1/nodes", headers=H(PC_USER)).json() if n["name"] == "pc-reporter")
requests.patch(f"{API}/v1/nodes/{pc['id']}/config", json={"min_confirmations": 1, "enforce": False}, headers=H(PC_USER)).raise_for_status()

t = time.time()
while time.time() - t < 90 and not status(pc["id"], PC_USER)["online"]:
    time.sleep(3)
requests.post(f"{API}/v1/nodes/{pc['id']}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 50}}, headers=H(PC_USER)).raise_for_status()

# the attacker address is the one the PC's agent logged as the attack; the board must end up with exactly that address in its kernel set
attacker = None
t = time.time()
while time.time() - t < 300:
    if attacker is None:
        m = re.search(r"attack from (\d+\.\d+\.\d+\.\d+)", sh("docker", "logs", "xdev-pc").stderr + sh("docker", "logs", "xdev-pc").stdout)
        attacker = m.group(1) if m else None
    if attacker and attacker in board("nft list set ip cloudily blocklist 2>/dev/null"):
        break
    time.sleep(4)
p = status(pc["id"], PC_USER)["status"]
new = {attacker} if attacker and attacker in board("nft list set ip cloudily blocklist 2>/dev/null") else set()
print("PC detected attacker:", attacker, "| published:", p.get("stats", {}).get("published"), "| fees:", p.get("chain", {}).get("fees_stroops", 0) / 1e7, "XLM")
print("attacker present in the board's kernel set:", bool(new), "| seconds:", int(time.time() - t))
ok = bool(attacker) and bool(p.get("stats", {}).get("published")) and bool(new)

# cleanup: enforcement off on the board, remove the test blocks, remove the PC container
requests.patch(f"{API}/v1/nodes/{board_node['id']}/config", json={"enforce": False}, headers=H(BOARD_USER_DASH))
for ip in new:
    requests.post(f"{API}/v1/nodes/{board_node['id']}/commands", json={"kind": "unblock", "params": {"ip": ip}}, headers=H(BOARD_USER_DASH))
sh("docker", "rm", "-f", "xdev-pc"); sh("docker", "volume", "rm", "xdev-pc")
print("CROSS-DEVICE TEST PASSED" if ok else "CROSS-DEVICE TEST FAILED")
sys.exit(0 if ok else 1)
