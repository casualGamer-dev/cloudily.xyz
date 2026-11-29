import os, sys, time, subprocess, resource
os.environ.setdefault("OMP_NUM_THREADS", "1"); os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
sys.path.insert(0, "/home/arduino/cloudily"); os.chdir("/home/arduino/cloudily")
import numpy as np, torch
torch.set_num_threads(1)
from cloudboot.detector import Detector
from cloudboot import sensor
rss = lambda: int(open("/proc/self/status").read().split("VmRSS:")[1].split()[0]) // 1024

d, rp = Detector(), sensor.Replay()
fl = rp.flows(False, n=2000)
t = time.time(); [d.predict(f) for f in fl[:500]]; dt = time.time() - t
print(f"detector single-flow: {500/dt:.0f} flows/s ({dt/500*1000:.2f} ms each) | rss {rss()} MB")
X = np.stack([d.vector(f) for f in fl]); t = time.time(); d.score(X); dt = time.time() - t
print(f"detector batch of {len(fl)}: {len(fl)/dt:.0f} flows/s")

from threatshare.defense import LocalDefense
nft = lambda *a: subprocess.run(["nft", *a], capture_output=True, text=True).stdout
base = nft("list", "chain", "ip", "filter", "input").count("drop")
print("drop rules before:", base)
df = LocalDefense(enable_firewall=True)
ip = lambda i: f"198.18.{i // 250}.{i % 250 + 1}"
done, t0 = 0, time.time()
for target in (100, 400, 1000, 2000):
    t = time.time()
    for i in range(done, target):
        df.apply_threat_indicators([ip(i)], {"attack": "stress", "score": 0.9})
    dt = time.time() - t
    t = time.time(); n = nft("list", "chain", "ip", "filter", "input").count("drop"); lt = time.time() - t
    done = target
    print(f"  rules {n:5d}: last {target and 0 or 0}batch {dt:6.1f}s ({dt/ (target - (0 if target==100 else {400:100,1000:400,2000:1000}[target]))*1000:.0f} ms/rule) | nft list {lt*1000:.0f} ms | rss {rss()} MB")
    if time.time() - t0 > 420: break
t = time.time(); r = [df.revoke_rule(ip(i)) for i in range(20)]; print(f"revoke 20 rules at ~{done}: {(time.time()-t)/20*1000:.0f} ms each, ok={all(r)}")
print("clearing:", nft("flush", "chain", "ip", "filter", "input") == "", "| left:", nft("list", "chain", "ip", "filter", "input").count("drop"))
