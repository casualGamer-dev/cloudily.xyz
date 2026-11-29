import os, sys, time, subprocess
sys.path.insert(0, "/home/arduino/cloudily"); os.chdir("/home/arduino/cloudily")
from threatshare.defense import LocalDefense
ip = lambda i: f"198.18.{i // 250}.{i % 250 + 1}"
nft = lambda *a: subprocess.run(["nft", *a], capture_output=True, text=True).stdout
d = LocalDefense(enable_firewall=True)
print("backend:", d.linux_firewall_backend)
N = 2000
t = time.time(); d.apply_threat_indicators([ip(i) for i in range(N)], {"attack_type": "bench", "score": .9}); dt = time.time() - t
print(f"batch of {N} in ONE call:   {dt*1000:7.0f} ms total  ({dt/N*1000:.2f} ms/address)   [old per-rule code: ~45 ms/address = ~{N*0.045:.0f} s]")
t = time.time(); n = nft("list", "set", "ip", "cloudily", "blocklist").count("198.18."); lt = time.time() - t
print(f"elements in set: {n} | nft list set: {lt*1000:.0f} ms")
t = time.time(); [d.apply_threat_indicators([ip(N + i)], {"attack_type": "bench"}) for i in range(100)]; dt = time.time() - t
print(f"100 single adds (agent's normal path, 1 address/call): {dt/100*1000:.1f} ms each")
t = time.time(); r = [d.revoke_rule(ip(i)) for i in range(20)]; print(f"revoke 20 individually: {(time.time()-t)/20*1000:.1f} ms each, ok={all(r)}")
t = time.time(); c = d.clear_all_rules(); print(f"clear_all_rules: {c} removed in {(time.time()-t)*1000:.0f} ms | left in set: {nft('list','set','ip','cloudily','blocklist').count('198.18.')}")
