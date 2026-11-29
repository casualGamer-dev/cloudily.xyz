"""1-hour soak on the Uno Q: steady load through the real capture -> score path; sample resources every minute."""
# Paths on the board assume the home directory /home/arduino (the agent is deployed in ~/cloudily).
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import os, sys, time, requests, paramiko
API, U, MINUTES, FPS = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000"), sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); H = {"X-Dev-User": U}
NODE = next(n["id"] for n in requests.get(API + "/v1/nodes", headers=H).json() if n["name"] == "uno-q")
status = lambda: requests.get(f"{API}/v1/nodes/{NODE}", headers=H, timeout=20).json()["status"]
ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy()); ssh.connect(_os.environ["BOARD_HOST"], username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"])
ssh.get_transport().set_keepalive(20)
def board(cmd, t=60):
    _, o, e = ssh.exec_command(cmd, timeout=t); return o.read().decode().strip()
ssh.open_sftp().put(os.path.join(os.path.dirname(__file__), "loadgen.py"), "/home/arduino/loadgen.py")
requests.patch(f"{API}/v1/nodes/{NODE}/config", json={"enforce": False}, headers=H).raise_for_status()
requests.patch(API + "/v1/tenant", json={"sharing": False}, headers=H); time.sleep(6)
board("sudo ip addr add 203.0.113.1/32 dev lo; sudo ip addr add 203.0.113.9/32 dev lo")
board(f"sudo sh -c 'nohup python3 /home/arduino/loadgen.py {FPS} {MINUTES * 60 + 30} > /home/arduino/loadgen.log 2>&1 &'")
PROBE = ("P=$(pgrep -f '[v]env/bin/python -m cloudboot.agent run' | tail -1); echo $(ps -o rss=,nlwp= -p $P) $(sudo ls /proc/$P/fd | wc -l) "
         "$(awk '{print $14+$15}' /proc/$P/stat) $(($(cat /sys/class/thermal/thermal_zone0/temp)/1000)) $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)")
print("min  rss_MB threads fds  cpu%  tempC  mem_avail_MB  flows_total  flows_dropped  kernel_drops  pending  active_flows", flush=True)
prev, t0 = None, time.time()
try:
    for m in range(MINUTES + 1):
        rss, thr, fds, ticks, temp, avail = board(PROBE).split(); st = status(); c = st.get("capture", {})
        cpu = "" if prev is None else f"{(int(ticks) - prev) / 60:.0f}"
        prev = int(ticks)
        print(f"{m:3d}  {int(rss)//1024:6d} {thr:>7} {fds:>3} {cpu:>5} {temp:>6} {avail:>13} {st['stats']['flows']:>12} {c.get('flows_dropped',0):>14} {c.get('kernel_drops',0):>13} {c.get('pending_flows',0):>8} {c.get('active_flows',0):>12}", flush=True)
        time.sleep(max(0, t0 + (m + 1) * 60 - time.time()))
finally:
    board("sudo pkill -f '[l]oadgen.py'; sudo ip addr del 203.0.113.1/32 dev lo; sudo ip addr del 203.0.113.9/32 dev lo")
    requests.patch(f"{API}/v1/nodes/{NODE}/config", json={"enforce": True}, headers=H)
    requests.patch(API + "/v1/tenant", json={"sharing": True}, headers=H)
    print("restored: load stopped, aliases removed, enforcement and sharing back on", flush=True)
