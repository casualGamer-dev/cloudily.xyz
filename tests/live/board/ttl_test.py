# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import os, re, sys, time, requests, paramiko
API, U = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000"), sys.argv[1]; H = {"X-Dev-User": U}
NODE = next(n["id"] for n in requests.get(API + "/v1/nodes", headers=H).json() if n["name"] == "uno-q")
ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy()); ssh.connect(_os.environ["BOARD_HOST"], username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"])
def board(cmd):
    _, o, e = ssh.exec_command(cmd, timeout=60); return o.read().decode()
elements = lambda: set(re.findall(r"203\.0\.113\.\d+", board("sudo nft list set ip cloudily blocklist 2>/dev/null")))
patch = lambda **k: requests.patch(f"{API}/v1/nodes/{NODE}/config", json=k, headers=H).raise_for_status()
patch(block_ttl_sec=60, enforce=True); requests.patch(API + "/v1/tenant", json={"sharing": False}, headers=H); time.sleep(6)
before = elements()
requests.post(f"{API}/v1/nodes/{NODE}/commands", json={"kind": "simulate_attack", "params": {"family": "Syn", "flows": 5}}, headers=H).raise_for_status()
t0 = time.time(); new = set()
while time.time() - t0 < 60 and not new:
    time.sleep(2); new = elements() - before
print(f"blocked in kernel after {time.time()-t0:.0f}s:", new)
t1 = time.time()
while time.time() - t1 < 150 and new & elements():
    time.sleep(3)
gone = not (new & elements())
print(f"rule removed by the agent after {time.time()-t1:.0f}s (ttl=60s): {gone}")
print(board("grep -a 'expired' ~/cloudily/agent.log | tail -2"))
patch(block_ttl_sec=3600); requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H)
