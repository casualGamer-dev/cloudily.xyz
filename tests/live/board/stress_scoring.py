# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import os, sys, time, requests, paramiko
API = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
U = sys.argv[1]; H = {"X-Dev-User": U}
NODE = next(n["id"] for n in requests.get(API + "/v1/nodes", headers=H).json() if n["name"] == "uno-q")
status = lambda: requests.get(f"{API}/v1/nodes/{NODE}", headers=H).json()["status"]
ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(_os.environ["BOARD_HOST"], username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"], timeout=15)
def board(cmd, t=120):
    _, o, e = ssh.exec_command(cmd, timeout=t); return (o.read().decode() + e.read().decode()).strip()
ssh.open_sftp().put(os.path.join(os.path.dirname(__file__), "loadgen.py"), "/home/arduino/loadgen.py")

# keep the test inert: no firewall rules, nothing published
requests.patch(f"{API}/v1/nodes/{NODE}/config", json={"enforce": False}, headers=H).raise_for_status()
requests.patch(API + "/v1/tenant", json={"sharing": False}, headers=H).raise_for_status()
time.sleep(6)
board("sudo ip addr add 203.0.113.1/32 dev lo; sudo ip addr add 203.0.113.9/32 dev lo")   # AFTER the agent started, so its allowlist doesn't know them
CPU = "P=$(pgrep -f '[v]env/bin/python -m cloudboot.agent run' | tail -1); a=$(awk '{print $14+$15}' /proc/$P/stat); sleep 10; b=$(awk '{print $14+$15}' /proc/$P/stat); echo $(( (b-a)/10 )) $(ps -o rss= -p $P) $(awk '{print $1}' /proc/loadavg) $(($(cat /sys/class/thermal/thermal_zone0/temp)/1000))"
print("offered_flows/s  scored/s  agent_cpu%  rss_MB  pending  flow_drops  rejected  attacks_flagged  load1  tempC")
try:
    for fps in (100, 300, 600, 1000, 1500):
        s0 = status(); st0 = s0["stats"]
        gen = ssh.exec_command(f"sudo python3 /home/arduino/loadgen.py {fps} 30")[1]
        time.sleep(12); cpu, rss, load, temp = board(CPU).split()
        out = gen.read().decode().strip()
        time.sleep(4); s1 = status(); st1 = s1["stats"]; c = s1.get("capture", {})
        print(f"{fps:15d}  {(st1['flows'] - st0['flows']) / 34:8.0f}  {cpu:>10}  {int(rss) // 1024:6d}  {c.get('pending_flows', 0):7d}  {c.get('flows_dropped', 0):10d}  {c.get('flows_rejected', 0):8d}  {st1['attacks'] - st0['attacks']:15d}  {load:>5}  {temp:>5}   [{out}]", flush=True)
        time.sleep(8)
finally:
    board("sudo ip addr del 203.0.113.1/32 dev lo; sudo ip addr del 203.0.113.9/32 dev lo")
    requests.patch(f"{API}/v1/nodes/{NODE}/config", json={"enforce": True}, headers=H)
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H)
    print("restored: aliases removed, enforcement and sharing back on")
