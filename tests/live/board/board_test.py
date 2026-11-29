"""PC agent container (acme) reports an attack; the Arduino Uno Q (globex, real iptables enforcement) must learn it from the chain and block it."""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import os, subprocess, time, requests, paramiko

API = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
IMG = "cloudboot-ai-aggregator:latest"
RID = int(time.time())
H = lambda u: {"X-Dev-User": f"{u}-{RID}"}
sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
CONTRACT = os.environ["CLOUDBOOT_CONTRACT"]

ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(_os.environ["BOARD_HOST"], username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"], timeout=15)
def board(cmd, t=120):
    _, o, e = ssh.exec_command(cmd, timeout=t); return o.read().decode() + e.read().decode()

for u in ("acme", "globex"):
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H(u)).raise_for_status()
tok = lambda u: requests.post(API + "/v1/enrollment-tokens", headers=H(u)).json()["token"]
env = {"CLOUDILY_BACKEND": API, "CLOUDBOOT_CONTRACT": CONTRACT, "SENSOR": "replay", "POLL_SEC": "2", "CONFIG_SEC": "2",
       "TELEMETRY_SEC": "2", "PUBLISH_DELAY_SEC": "1"}

# node a: container on this PC
sh("docker", "rm", "-f", "pc-a"); sh("docker", "volume", "rm", "pc-a")
denv = [x for k, v in env.items() for x in ("-e", f"{k}={v}")]
r = sh("docker", "run", "--rm", "-v", "pc-a:/data", *denv, IMG, "python", "-m", "cloudboot.agent", "enroll", "--token", tok("acme"), "--backend", API, "--name", "pc-a")
assert r.returncode == 0, r.stderr
sh("docker", "run", "-d", "--name", "pc-a", "-v", "pc-a:/data", "--memory", "700m", *denv, IMG)

# node uno-q: python agent on the board (root, so iptables works)
senv = " ".join(f"{k}={v}" for k, v in env.items()) + " CLOUDBOOT_HOME=/home/arduino/cloudily/data"
board("sudo pkill -f '[c]loudboot.agent run'; sleep 1; sudo rm -rf ~/cloudily/data; true")
out = board(f"cd ~/cloudily && sudo env {senv} .venv/bin/python -m cloudboot.agent enroll --token {tok('globex')} --backend {API} --name uno-q")
print("enroll on board:", out.strip()[-200:])
board(f"cd ~/cloudily && (sudo env {senv} setsid nohup .venv/bin/python -m cloudboot.agent run > agent.log 2>&1 < /dev/null &)")

ids = {}
for n, u in (("pc-a", "acme"), ("uno-q", "globex")):
    ids[n] = next(x["id"] for x in requests.get(API + "/v1/nodes", headers=H(u)).json() if x["name"] == n)
requests.patch(f"{API}/v1/nodes/{ids['uno-q']}/config", json={"min_confirmations": 1, "enforce": True}, headers=H("globex")).raise_for_status()
requests.patch(f"{API}/v1/nodes/{ids['pc-a']}/config", json={"min_confirmations": 1}, headers=H("acme")).raise_for_status()
user = {"pc-a": "acme", "uno-q": "globex"}

t = time.time()
while time.time() - t < 150:
    st = {n: requests.get(f"{API}/v1/nodes/{i}", headers=H(user[n])).json() for n, i in ids.items()}
    if all(s["online"] for s in st.values()):
        break
    time.sleep(3)
print("online:", {n: s["online"] for n, s in st.items()}, "| mode:", {n: s["status"].get("mode") for n, s in st.items()})

requests.post(f"{API}/v1/nodes/{ids['pc-a']}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 50}}, headers=H("acme")).raise_for_status()
t = time.time()
while time.time() - t < 240:
    st = {n: requests.get(f"{API}/v1/nodes/{i}", headers=H(user[n])).json()["status"] for n, i in ids.items()}
    if st["pc-a"].get("stats", {}).get("published") and st["uno-q"].get("stats", {}).get("learned"):
        break
    time.sleep(3)
print("pc-a published:", st["pc-a"].get("stats", {}).get("published"), "| uno-q learned:", st["uno-q"].get("stats", {}).get("learned"))
time.sleep(5)
print("uno-q drop rules:\n", board("sudo iptables -S INPUT | grep -c DROP; sudo iptables -S INPUT | grep DROP | head -3; sudo nft list ruleset 2>/dev/null | grep -c ' drop'"))
print("uno-q resources:\n", board("ps -o rss=,pcpu=,etime= -p $(pgrep -f 'cloudboot.agent run' | head -1); free -m | sed -n 2p; ss -ltn | tail -n +2 | grep -v 127.0.0 | wc -l"))
print("agent.log tail:\n", board("tail -5 ~/cloudily/agent.log"))
