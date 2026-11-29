"""TCP-only parity over several pcap chunks: how do CICFlowMeter's flag counts and packet-length stats relate to ours?
    python ai/parity_tcp.py data/cic/tftp_window.parquet chunk1 [chunk2 ...]
"""
import sys
import numpy as np
import pandas as pd
sys.path.insert(0, ".")
from ai.data_v2 import FEATURES
from ai.parity_check import RENAME, our_flows

c = pd.read_parquet(sys.argv[1]).rename(columns=RENAME)
c = c[c["Protocol"] == 6].copy()
c["_t"] = (pd.to_datetime(c["Timestamp"], format="mixed") - pd.Timestamp("1970-01-01")).dt.total_seconds() + 4 * 3600
pairs = []
for pc in sys.argv[2:]:
    n, flows, last = our_flows(pc)
    o = {}
    for f in flows:
        o.setdefault((f.src, f.sport, f.dst, f.dport, f.proto), []).append(f)
    for _, r in c.iterrows():
        for f in o.get((r["Source IP"].strip(), r["Source Port"], r["Destination IP"].strip(), r["Destination Port"], 6), []):
            if abs(f.start / 1e6 - r["_t"]) < 0.01:
                pairs.append((r, f)); break
print("TCP rows in window:", len(c), "| matched:", len(pairs))
cols = ["Total Fwd Packets", "Total Backward Packets", "SYN Flag Count", "FIN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "Fwd PSH Flags", "Packet Length Mean", "Packet Length Std"]
out = []
for r, f in pairs:
    x = f.features()
    out.append([v for k in cols for v in (x[k], float(r[k]) if np.isfinite(float(r[k])) else -1)])
hdr = [h for k in cols for h in (k[:10] + " ours", k[:10] + " CIC")]
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
print(pd.DataFrame(out, columns=hdr).round(2).to_string())
