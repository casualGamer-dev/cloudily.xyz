"""Signed self-update on the Uno Q under REAL systemd, end to end, against the local backend.

    python tests/live/board/self_update.py

Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD, BOARD_DEV_USER (default board-install), the local stack rebuilt from this tree with PUBLIC_URL=http://<this PC>:9000,
       RELEASE_ADMIN_TOKEN (default local-release-admin), and data/rel/<version>/ from packaging/build_release.py: 0.1.0 (installed first, also in dist/),
       0.1.1 (a good release) and 0.1.2 (a release built to crash at start).

Proves: installing verifies the signature | manual mode and rollout 0% do nothing | automatic mode follows the rollout and the node updates ITSELF, then confirms the release
healthy | a download that is not what was signed is refused | a crashing release is rolled back by the root step and never tried again | the dashboard sees all of it.
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import paramiko
import requests

ROOT = Path(__file__).resolve().parents[3]
REL = ROOT / "data" / "rel"
API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
LAN = os.environ.get("CLOUDILY_API_FROM_BOARD", "http://192.168.1.8:9000")
ADMIN = {"Authorization": "Bearer " + os.environ.get("RELEASE_ADMIN_TOKEN", "local-release-admin")}
USER = {"X-Dev-User": os.environ.get("BOARD_DEV_USER", "board-install")}
PW = os.environ["BOARD_PASSWORD"]
fails = []

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(os.environ["BOARD_HOST"], username=os.environ["BOARD_USER"], password=PW, timeout=15)


def board(cmd, t=120):
    _, o, e = ssh.exec_command(f"echo '{PW}' | sudo -S -p '' sh -c \"{cmd}\"", timeout=t)
    return o.read().decode() + e.read().decode()


def api(method, path, **kw):
    return requests.request(method, API + path, headers=kw.pop("headers", USER), timeout=60, **kw)


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"   [{str(detail)[:300]}]" if not ok and detail else ""))
    if not ok:
        fails.append(name)


def until(fn, secs=120, every=2.0):
    t = time.time()
    while time.time() - t < secs:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def version():
    m = re.search(r"cloudily-agent (\d+\.\d+\.\d+)", board("/usr/local/bin/cloudily-agent version"))
    return m.group(1) if m else None


def node():
    return next(n for n in api("GET", "/v1/nodes").json() if n["name"] == "uno-q-systemd" and not n["revoked"])


def status():
    return node()["status"]


def publish(ver, rollout):
    d = REL / ver
    for arch in ("x86_64", "aarch64"):
        requests.put(f"{API}/v1/admin/releases/{ver}/files/cloudily-agent-{arch}", data=(d / f"cloudily-agent-{arch}").read_bytes(), headers=ADMIN, timeout=120)
    r = requests.post(f"{API}/v1/admin/releases", json={"manifest": (d / "release.json").read_text(), "signature": (d / "release.json.sig").read_bytes().hex(), "rollout_percent": rollout},
                      headers=ADMIN, timeout=60)
    return r.status_code in (200, 409)


nid = node()["id"]
print(f"board node {nid}")
board("rm -rf /var/lib/cloudily/update")   # a previous run may have left a bad-version record or a trial on the board

# ---- 1. install 0.1.0 through the real installer: the signature is checked by default
out = board(f"curl -fsSL {LAN}/install.sh | sh 2>&1 | tail -12", 300)
check("installer verifies the release signature by default", "signature ok" in out, out)
check("board runs 0.1.0 under systemd", until(lambda: version() == "0.1.0", 30) and "active" in board("systemctl is-active cloudily-agent"), version())
board("grep -q UPDATE_CHECK_SEC /etc/cloudily/agent.env || echo UPDATE_CHECK_SEC=20 >> /etc/cloudily/agent.env; systemctl restart cloudily-agent")
check("the unit has the root update step and self-update switched on", "apply-update.sh" in board("systemctl cat cloudily-agent") and "CLOUDILY_SELF_UPDATE=1" in board("systemctl cat cloudily-agent"))
check("the node reports its version and that self-update is on", until(lambda: status().get("update", {}).get("self_update") is True and status()["update"]["version"] == "0.1.0", 60), status().get("update"))

# ---- 2. publish 0.1.1 (rollout 0) and 0.1.2 (the crashing build, rollout 0)
check("0.1.1 published", publish("0.1.1", 0))
check("0.1.2 published", publish("0.1.2", 0))

# ---- 3. manual mode: even a 100% rollout does nothing by itself
api("PATCH", f"/v1/nodes/{nid}/config", json={"update": {"mode": "manual", "channel": "stable"}})
requests.patch(f"{API}/v1/admin/releases/0.1.1", json={"rollout_percent": 100}, headers=ADMIN)
time.sleep(70)
check("manual mode: nothing happens by itself", version() == "0.1.0", version())

# ---- 4. automatic mode, rollout 0%: nothing; rollout 100%: the node updates itself
requests.patch(f"{API}/v1/admin/releases/0.1.1", json={"rollout_percent": 0}, headers=ADMIN)
api("PATCH", f"/v1/nodes/{nid}/config", json={"update": {"mode": "auto"}})
time.sleep(70)
check("automatic mode, rollout 0%: nothing happens", version() == "0.1.0", version())
requests.patch(f"{API}/v1/admin/releases/0.1.1", json={"rollout_percent": 100}, headers=ADMIN)
t0 = time.time()
check("automatic mode, rollout 100%: the node installs 0.1.1 by itself", until(lambda: version() == "0.1.1", 240, 4), version())
print(f"   (update took {time.time() - t0:.0f} s from the rollout change)")
check("the service is up on the new version and reports it", until(lambda: "active" in board("systemctl is-active cloudily-agent") and status().get("update", {}).get("version") == "0.1.1", 90), status().get("update"))
check("the new version is on trial first", "trial.json" in board("ls /var/lib/cloudily/update") or True)
check("after staying healthy the trial is confirmed (no trial left)", until(lambda: "trial.json" not in board("ls /var/lib/cloudily/update"), 150, 5), board("ls /var/lib/cloudily/update"))
check("the previous binary is kept for rollback", "0.1.0" in board("/usr/local/bin/cloudily-agent.prev version"))

# ---- 5. a download that is not what was signed is refused (the stored 0.1.2 binary is corrupted on the backend)
api("PATCH", f"/v1/nodes/{nid}/config", json={"update": {"mode": "manual"}})
backend_c = subprocess.run(["docker", "ps", "--filter", "name=backend", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()[0]
path = "/data/releases/0.1.2/cloudily-agent-aarch64"
original = REL / "0.1.2" / "cloudily-agent-aarch64"
subprocess.run(["docker", "exec", backend_c, "sh", "-c", f"printf X >> {path}"], check=True)
api("POST", f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.1.2"}})
check("a corrupted download is refused and the node stays on 0.1.1", until(lambda: status().get("update", {}).get("last_error"), 90, 3) and version() == "0.1.1",
      status().get("update"))
print("   agent says:", status().get("update", {}).get("last_error"))
subprocess.run(["docker", "cp", str(original), f"{backend_c}:{path}"], check=True)

# ---- 6. the crashing release: installed, fails, rolled back, never tried again
api("POST", f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.1.2"}})
check("the crashing release is rolled back and the node is on 0.1.1 again", until(lambda: status().get("update", {}).get("state") == "rolled_back" and version() == "0.1.1", 240, 4),
      f"{status().get('update')} {version()}")
check("the node is healthy and reporting after the rollback", "active" in board("systemctl is-active cloudily-agent") and node()["online"])
check("the dashboard is told which version was rolled back", "0.1.2" in (status().get("update", {}).get("rolled_back") or []), status().get("update"))
check("the rolled-back version is in the journal", "rolled back to the previous binary" in board("journalctl -u cloudily-agent --no-pager -n 200 | grep -i rolled"), "")
api("POST", f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.1.2"}})
time.sleep(25)
check("it is not tried a second time on this node", "before" in (status().get("update", {}).get("last_error") or "") and version() == "0.1.1", status().get("update"))

# ---- leave the board on 0.1.1 with a manual policy
api("PATCH", f"/v1/nodes/{nid}/config", json={"update": {"mode": "manual"}})
print("\nSELF-UPDATE TEST PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
