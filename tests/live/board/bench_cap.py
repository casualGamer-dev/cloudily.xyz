import sys, time, os, struct, socket
sys.path.insert(0, "/home/arduino/cloudily"); os.chdir("/home/arduino/cloudily")
from scapy.layers.inet import IP, UDP
from cloudboot import sensor
N = 5000
raws = [bytes(IP(src=f"203.0.113.{i%250+1}", dst="10.0.0.1") / UDP(sport=1000 + i % 60000, dport=9) / (b"x" * 64)) for i in range(N)]
cap = sensor.Capture()
t = time.time(); [IP(r) for r in raws]; d1 = time.time() - t
print(f"scapy dissect only:          {N/d1:7.0f} pkt/s ({d1/N*1e6:.0f} us/pkt)")
pk = [IP(r) for r in raws]
t = time.time(); [cap._on_packet(p) for p in pk]; d2 = time.time() - t
print(f"agent _on_packet (flow meter): {N/d2:7.0f} pkt/s ({d2/N*1e6:.0f} us/pkt)")
t = time.time()
for r in raws:   # minimal hand parser: what a struct-based sensor would pay
    ihl = (r[0] & 15) * 4; proto = r[9]; src = r[12:16]; sport, dport = struct.unpack("!HH", r[ihl:ihl + 4])
d3 = time.time() - t
print(f"struct header parse only:    {N/d3:7.0f} pkt/s ({d3/N*1e6:.0f} us/pkt)")
