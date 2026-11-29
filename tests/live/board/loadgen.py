"""Runs ON the board as root. Sends UDP flows from a local alias address (unknown to the agent's allowlist) to another alias over lo,
so the agent captures them, scores them and reacts. Usage: loadgen.py <flows_per_sec> <seconds> ; 4 packets per flow, new source port each flow."""
# Needs: BOARD_HOST, BOARD_USER, BOARD_PASSWORD (the Uno Q or any Linux host reachable over SSH; passwordless sudo),
#        CLOUDILY_API (default http://127.0.0.1:9000: a running local stack), CLOUDBOOT_CONTRACT where the script enrols agents.
import os as _os
import socket, sys, time
fps, secs = float(sys.argv[1]), float(sys.argv[2])
end, sent, i = time.time() + secs, 0, 0
t0 = time.time()
while time.time() < end:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("203.0.113.1", 0))
    for _ in range(4):
        s.sendto(b"x" * 64, ("203.0.113.9", 9))
    s.close(); i += 1
    ahead = i / fps - (time.time() - t0)
    if ahead > 0:
        time.sleep(ahead)
print(f"sent {i} flows ({i * 4} pkts) in {time.time() - t0:.1f}s = {i / (time.time() - t0):.0f} flows/s")
