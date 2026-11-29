"""Traffic for the demo: a UDP flood plus an HTTP flood against the demo node, so the dashboard's packet and CPU charts really move.
usage: flood.py <target-host> [seconds]
This is real traffic, but it comes from a private Docker address, which the agent never judges (it never blocks private ranges).
The detection you watch on the Attack demo page comes from the replayed attack, which is labelled as such there."""
import socket, sys, threading, time, urllib.request

host, secs = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 20
end = time.time() + secs
sent = [0, 0]

def udp():
    while time.time() < end:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(4):
            s.sendto(b"x" * 64, (host, 9)); sent[0] += 1
        s.close()

def http():
    while time.time() < end:
        try:
            urllib.request.urlopen(f"http://{host}/?q={sent[1]}", timeout=1).read(); sent[1] += 1
        except Exception:
            time.sleep(0.05)

ts = [threading.Thread(target=f, daemon=True) for f in (udp,) * 4 + (http,) * 8]
[t.start() for t in ts]
while time.time() < end:
    time.sleep(2); print(f"{int(end - time.time())}s left: {sent[0]} UDP packets, {sent[1]} HTTP requests", flush=True)
