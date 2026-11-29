"""4 agent containers (own netns + iptables each), enforcement ON for a/b/c and OFF for d. a reports an attack; peers should block it."""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import os, subprocess, time, requests

API = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
IMG = "cloudboot-ai-aggregator:latest"   # the agent image
RID = int(time.time())
H = lambda u: {"X-Dev-User": f"{u}-{RID}"}
sh = lambda *a, **k: subprocess.run(a, capture_output=True, text=True, **k)

nodes = {"a": "acme", "b": "globex", "c": "globex", "d": "globex"}
enforce = {"a": True, "b": True, "c": True, "d": False}
sh("docker", "network", "rm", "devnet")
sh("docker", "network", "create", "devnet")
for u in ("acme", "globex"):
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H(u)).raise_for_status()

ids = {}
for n, u in nodes.items():
    sh("docker", "rm", "-f", f"dev-{n}"); sh("docker", "volume", "rm", f"dev-{n}")
    tok = requests.post(API + "/v1/enrollment-tokens", headers=H(u)).json()["token"]
    env = ["-e", f"CLOUDILY_BACKEND={API}", "-e", f"CLOUDBOOT_CONTRACT={os.environ['CLOUDBOOT_CONTRACT']}",
           "-e", "SENSOR=replay", "-e", "POLL_SEC=2", "-e", "CONFIG_SEC=2", "-e", "TELEMETRY_SEC=2", "-e", "PUBLISH_DELAY_SEC=1"]
    r = sh("docker", "run", "--rm", "-v", f"dev-{n}:/data", *env, IMG, "python", "-m", "cloudboot.agent", "enroll",
           "--token", tok, "--backend", API, "--name", n)
    assert r.returncode == 0, r.stderr
    sh("docker", "run", "-d", "--name", f"dev-{n}", "--network", "devnet", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
       "--memory", "700m", "-v", f"dev-{n}:/data", *env, IMG)
    ids[n] = next(x["id"] for x in requests.get(API + "/v1/nodes", headers=H(u)).json() if x["name"] == n)
    requests.patch(f"{API}/v1/nodes/{ids[n]}/config", json={"min_confirmations": 1, "enforce": enforce[n]}, headers=H(u)).raise_for_status()
print("started 4 containers:", {n: sh("docker", "inspect", "-f", "{{.NetworkSettings.Networks.devnet.IPAddress}}", f"dev-{n}").stdout.strip() for n in nodes})

t = time.time()
while time.time() - t < 120:
    st = {n: requests.get(f"{API}/v1/nodes/{ids[n]}", headers=H(u)).json() for n, u in nodes.items()}
    if all(s["online"] for s in st.values()):
        break
    time.sleep(3)
print("online:", {n: s["online"] for n, s in st.items()}, "| mode:", {n: s["status"].get("mode") for n, s in st.items()})

requests.post(f"{API}/v1/nodes/{ids['a']}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 50}},
              headers=H("acme")).raise_for_status()
t = time.time()
while time.time() - t < 180:
    st = {n: requests.get(f"{API}/v1/nodes/{ids[n]}", headers=H(u)).json()["status"] for n, u in nodes.items()}
    if st["a"].get("stats", {}).get("published") and all(st[n].get("stats", {}).get("learned") for n in "bcd"):
        break
    time.sleep(3)
print("a published:", st["a"].get("stats", {}).get("published"), "| learned:", {n: st[n].get("stats", {}).get("learned") for n in "bcd"})

time.sleep(5)
for n in nodes:
    import re
    out = sh("docker", "exec", f"dev-{n}", "sh", "-c", "iptables -S INPUT; nft list set ip cloudily blocklist 2>/dev/null").stdout
    drops = re.findall(r"\d+\.\d+\.\d+\.\d+", out)
    print(f"  {n} (enforce={enforce[n]}): {len(drops)} blocked address(es) {drops[:2]}")
