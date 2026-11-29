"""Ramp a UDP flood from this PC at the board while the agent captures live; sample the board's agent each stage."""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import socket, threading, time, sys, paramiko, requests
API = _os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000"); H = {"X-Dev-User": "globex-1795379290"}
NODE = next(n["id"] for n in requests.get(API + "/v1/nodes", headers=H).json() if n["name"] == "uno-q")
def capstats():
    return requests.get(f"{API}/v1/nodes/{NODE}", headers=H).json()["status"].get("capture", {})
def flows():
    st = requests.get(f"{API}/v1/nodes/{NODE}", headers=H).json()["status"]; return st.get("stats", {}).get("flows", 0)
BOARD = _os.environ["BOARD_HOST"]
ssh = paramiko.SSHClient(); ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(BOARD, username=_os.environ["BOARD_USER"], password=_os.environ["BOARD_PASSWORD"], timeout=15)
def board(cmd):
    _, o, e = ssh.exec_command(cmd, timeout=60); return o.read().decode().strip()

def flood(pps, secs, flows_per_sec):
    """pps packets/s spread over 4 threads; a fresh source port every (pps/flows_per_sec) packets -> that many new flows/s."""
    stop = time.time() + secs; sent = [0]
    def worker():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); per = pps / 4; batch = max(1, int(per / 50)); every = max(1, int(pps / flows_per_sec))
        n = 0
        while time.time() < stop:
            t = time.time()
            for _ in range(batch):
                if n % every == 0:
                    s.close(); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(b"x" * 64, (BOARD, 9)); n += 1
            sent[0] += batch
            time.sleep(max(0, batch / per - (time.time() - t)))
    ts = [threading.Thread(target=worker) for _ in range(4)]; [t.start() for t in ts]
    return ts, sent

CPU = "P=$(pgrep -f '[v]env/bin/python -m cloudboot.agent run' | tail -1); a=$(awk '{print $14+$15}' /proc/$P/stat); sleep 10; b=$(awk '{print $14+$15}' /proc/$P/stat); echo $(( (b-a) ))"
PROBE = ("P=$(pgrep -f '[v]env/bin/python -m cloudboot.agent run' | tail -1); "
         "echo \"$(ps -o rss=,pcpu= -p $P | tr -s ' ') $(awk '{print $1}' /proc/loadavg) "
         "$(($(cat /sys/class/thermal/thermal_zone0/temp)/1000)) $(awk '/wlan0/{print $3, $5}' /proc/net/dev)\"")
print("stage          sent_pps  rss_MB  cpu%(of 1 core)  flows_scored/s  pkts_seen/s  kdrop  flow_drop  rejected  load1  tempC")
base = board(PROBE).split()
for pps, fps in ((0.0001, 0.0001), (500, 50), (2000, 200), (5000, 500), (10000, 1000), (20000, 2000)):
    f0 = flows(); c0 = capstats(); ts, sent = flood(pps, 30, fps) if pps >= 1 else ([], [0]); time.sleep(12); ticks = int(board(CPU)); p = board(PROBE).split(); [t.join() for t in ts]; time.sleep(4); fl = (flows() - f0) / 34; c1 = capstats(); pk = (c1.get("packets", 0) - c0.get("packets", 0)) / 34
    print(f"{pps:7.0f}pps/{fps:4.0f}fl  {sent[0]/30:8.0f}  {int(p[0])//1024:6d}  {ticks/10:14.0f}  {fl:14.0f}  {pk:11.0f}  {c1.get('kernel_drops',0):5d}  {c1.get('flows_dropped',0):9d}  {c1.get('flows_rejected',0):8d}  {p[2]:>5}  {p[3]:>5}", flush=True)
    time.sleep(10)
print("after flood (10s idle):", board(PROBE))
