"""Feature parity: the same packets through CICFlowMeter (rows already in the CIC-DDoS2019 CSV) and through our flow meter.

    python ai/parity_check.py data/cic/x_pcap/SAT-01-12-2018_0750 data/cic/tftp_window.parquet [utc_offset_hours=-4]

A flow matches when 5-tuple and start time (within 10 ms) agree. Only flows that START and END inside the pcap chunk are compared fairly,
so flows still active at the chunk edges are skipped (chunk is ~5 s; CIC's flow timeout is 120 s). Prints, per feature, how many matched flows agree
(relative difference under 1e-6 / 1e-3) and the median ratio ours/CIC where they differ.
"""
import datetime
import struct
import sys
from collections import defaultdict

import numpy as np
import pandas as pd

sys.path.insert(0, ".")
from ai.data_v2 import FEATURES
from cloudboot.flowmeter import FlowMeter
from cloudboot.sensor import parse_frame

RENAME = {"Total Length of Fwd Packets": "Fwd Packets Length Total", "Total Length of Bwd Packets": "Bwd Packets Length Total",
          "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max"}


def read_pcap(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        endian = "<" if hdr[:4] == bytes.fromhex("d4c3b2a1") else ">"
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            s, us, il, _ = struct.unpack(endian + "IIII", h)
            yield s + us / 1e6, f.read(il)


def our_flows(pcap):
    fm = FlowMeter(idle=120.0, max_active=1e12, max_flows=10_000_000)
    n = 0
    last = 0.0
    for ts, buf in read_pcap(pcap):
        p = parse_frame(buf)
        if p:
            fm.add(*p, ts=ts)
            n += 1
        last = ts
    return n, fm.expire(last + 1000), last


def main():
    pcap, parquet = sys.argv[1], sys.argv[2]
    off = float(sys.argv[3]) if len(sys.argv) > 3 else -4.0
    cic = pd.read_parquet(parquet).rename(columns=RENAME)
    missing = [f for f in FEATURES if f not in cic.columns]
    print("features missing from the CIC file:", missing)
    t = pd.to_datetime(cic["Timestamp"], format="mixed")
    cic["_t"] = (t - pd.Timestamp("1970-01-01")).dt.total_seconds() - off * 3600
    n, flows, last = our_flows(pcap)
    print(f"our meter: {n} packets -> {len(flows)} flows")
    ours = defaultdict(list)
    for f in flows:
        ours[(f.src, f.sport, f.dst, f.dport, f.proto)].append(f)
    cic["_k"] = list(zip(cic["Source IP"].str.strip(), cic["Source Port"], cic["Destination IP"].str.strip(), cic["Destination Port"], cic["Protocol"]))
    pairs = []
    for _, r in cic.iterrows():
        for f in ours.get(r["_k"], []):
            if abs(f.start / 1e6 - r["_t"]) < 0.01:
                pairs.append((r, f))
                break
    print(f"CIC rows in window: {len(cic)}, matched to one of our flows: {len(pairs)}")
    if not pairs:
        return
    # fair comparison: keep pairs where both flows ended well before the chunk end
    keep = [(r, f) for r, f in pairs if f.last / 1e6 < last - 1.0]
    print(f"flows that finished inside the chunk (compared): {len(keep)}")
    rows = []
    for name in FEATURES:
        a = np.array([f.features()[name] for _, f in keep], dtype=float)
        b = np.array([r[name] for r, _ in keep], dtype=float)
        rel = np.abs(a - b) / np.maximum(np.abs(b), 1e-9)
        same = np.isclose(a, b, rtol=1e-6, atol=1e-9)
        close = rel < 1e-3
        diff = ~same
        ratio = np.median(a[diff & (b != 0)] / b[diff & (b != 0)]) if (diff & (b != 0)).any() else float("nan")
        rows.append((name, same.mean(), close.mean(), ratio))
    print(f"{'feature':32} {'exact':>7} {'<0.1%':>7} {'median ours/CIC when different':>32}")
    for name, e, c, ra in sorted(rows, key=lambda x: x[1]):
        print(f"{name:32} {e:7.1%} {c:7.1%} {ra:32.4g}")


if __name__ == "__main__":
    main()
