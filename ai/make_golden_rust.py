"""Dev tool: write language-neutral golden data from the Python reference into tests/golden/rust/ for the Rust agent (agent-rs) to check itself against.

  model        raw little-endian f32 files from tests/golden/mlp_golden.npz (scores, one Adam step) + models/cloudboot.bin
  fedavg       two models, their self-declared sample counts (one above MAX_SAMPLE_WEIGHT), and the expected CBM1 bytes of the average
  frames       Ethernet frames (hex) and what cloudboot.sensor.parse_frame returns for them
  flows        a seeded packet sequence and the features the streaming flow meter produces for every flow

Re-run after any change to the model, the flow meter or the parser:  python ai/make_golden_rust.py
"""
import json
import random
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aggregator import MAX_WEIGHT, fedavg  # noqa: E402
from cloudboot import flowmeter  # noqa: E402
from cloudboot.mlp import MLP  # noqa: E402
from cloudboot.sensor import parse_frame  # noqa: E402

OUT = ROOT / "tests" / "golden" / "rust"
OUT.mkdir(parents=True, exist_ok=True)


def f32(name: str, a):
    np.asarray(a, "<f4").tofile(OUT / name)


def model():
    g = np.load(ROOT / "tests" / "golden" / "mlp_golden.npz")
    for k in ("X", "scores", "Zb", "yb", "p0", "g", "p1"):
        f32(f"mlp_{k}.f32", g[k])
    return {"n_flows": len(g["X"]), "batch": len(g["Zb"])}


def fedavg_case():
    base = MLP.from_bytes((ROOT / "models" / "cloudboot.bin").read_bytes())
    rng = np.random.default_rng(5)
    a = MLP([p + rng.normal(0, 0.05, p.shape).astype(np.float32) for p in base.p])
    b = MLP([p + rng.normal(0, 0.05, p.shape).astype(np.float32) for p in base.p])
    counts = [3, 50_000]                                           # the second is far above the cap and must be limited
    weights = [max(1, min(c, MAX_WEIGHT)) for c in counts]         # same expression as aggregator.main
    (OUT / "fedavg_a.cbm1").write_bytes(a.to_bytes())
    (OUT / "fedavg_b.cbm1").write_bytes(b.to_bytes())
    (OUT / "fedavg_out.cbm1").write_bytes(fedavg([a, b], weights).to_bytes())
    return {"counts": counts, "max_weight": MAX_WEIGHT, "weights": weights}


def frames():
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Dot1Q, Ether
    eth = lambda: Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
    rng, cases = random.Random(3), []
    add = lambda raw: cases.append({"hex": raw.hex(), "expect": list(p) if (p := parse_frame(raw)) else None})
    for _ in range(300):
        l4 = TCP(sport=rng.randint(1, 65535), dport=rng.randint(1, 65535), flags=rng.randint(0, 0x3F)) if rng.random() < .5 \
            else UDP(sport=rng.randint(1, 65535), dport=rng.randint(1, 65535))
        pl = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 300)))
        add(bytes(eth() / IP(src=".".join(str(rng.randint(1, 254)) for _ in range(4)), dst="10.0.0.1") / l4 / pl))
    ip = lambda: IP(src="1.2.3.4", dst="5.6.7.8")
    add(bytes(eth() / Dot1Q(vlan=7) / ip() / UDP(sport=1, dport=2)))                                              # VLAN tag
    add(bytes(eth() / ip() / TCP(sport=1, dport=2, flags="A")) + b"\0" * 6)                                       # NIC padding
    add(bytes(eth() / ip() / TCP(sport=4444, dport=443, flags="SA", options=[("MSS", 1460), ("NOP", None)]) / (b"x" * 37)))
    add(bytes(eth() / IP(src="1.2.3.4", dst="5.6.7.8") / ICMP()))                                                 # not TCP/UDP
    add(bytes(eth() / IPv6(src="::1", dst="::2") / TCP()))                                                        # not IPv4
    add(bytes(eth() / IP(frag=5, flags=0, proto=17) / (b"z" * 40)))                                               # non-first fragment
    good = bytes(eth() / ip() / TCP())
    for n in (0, 10, 20, 40):
        add(good[:n])                                                                                              # truncated
    return cases


def flows():
    rng, fm, t = random.Random(11), flowmeter.FlowMeter(), 1000.0
    keys = [(f"10.0.0.{i}", f"10.1.0.{i}", 1000 + i, 80, rng.choice((6, 17))) for i in range(40)]
    packets = []
    for _ in range(4000):
        s, d, sp, dp, pr = rng.choice(keys)
        if rng.random() < .4:
            s, d, sp, dp = d, s, dp, sp
        t += rng.random() * 0.01
        size = rng.choice((0, 40, 60, 512, 1400, rng.randint(0, 1500)))
        flags = rng.choice((0, 0x02, 0x10, 0x18, 0x11, 0x04)) if pr == 6 else 0
        packets.append([s, d, sp, dp, pr, size, flags, t])
        fm.add(s, d, sp, dp, pr, size, flags, t)
    expect = {f"{f.src}|{f.dst}|{f.sport}|{f.dport}|{f.proto}": f.features() for f in fm.expire(t + 100)}
    return {"packets": packets, "expire_at": t + 100, "expect": expect}


if __name__ == "__main__":
    info = {"model": model(), "fedavg": fedavg_case()}
    (OUT / "frames.json").write_text(json.dumps(frames()))
    (OUT / "flows.json").write_text(json.dumps(flows()))
    (OUT / "manifest.json").write_text(json.dumps(info, indent=1))
    print("wrote", OUT, info)
