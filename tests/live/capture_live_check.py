"""Live capture check for a real Linux kernel (needs root / NET_RAW): loopback datagrams must become one-packet flows. Not part of pytest."""
import socket, time, sys
sys.path.insert(0, "/app")  # run: docker run --rm --cap-add NET_RAW -v <this file>:/c.py cloudboot-ai-aggregator python /c.py
from cloudboot.sensor import Capture
cap = Capture(); cap.start(); time.sleep(1)
rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); rx.bind(("127.0.0.1", 9999))
for i in range(30):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"hello" * 10, ("127.0.0.1", 9999)); s.close()
time.sleep(0.5); cap._flush(now=time.time() + 100)
flows = cap.drain(100)
print("scapy imported:", "scapy" in sys.modules, "| packets seen:", cap.packets, "| flows:", len(flows), "| stats:", cap.stats())
src, f = flows[0]
print("first flow src", src, "fwd pkts", f["Total Fwd Packets"], "fwd bytes", f["Fwd Packets Length Total"])
assert flows and src == "127.0.0.1" and f["Fwd Packets Length Total"] == 50
print("LIVE CAPTURE OK in container")
