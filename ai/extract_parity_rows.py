"""Pull the CICFlowMeter rows for a time window out of a big CIC-DDoS2019 CSV inside its zip (streamed, never extracted).
    python ai/extract_parity_rows.py data/cic/csvs/CSV-01-12.zip 01-12/TFTP.csv "2018-12-01 13:50:30" "2018-12-01 13:50:45" data/cic/tftp_window.parquet
"""
import sys
import zipfile
import pandas as pd

zpath, member, t0, t1, out = sys.argv[1:6]
hits = []
with zipfile.ZipFile(zpath).open(member) as f:
    for ch in pd.read_csv(f, chunksize=500_000, low_memory=False):
        ch.columns = [c.strip() for c in ch.columns]
        m = ch[(ch["Timestamp"] >= t0) & (ch["Timestamp"] <= t1)]
        if len(m):
            hits.append(m)
d = pd.concat(hits)
d.to_parquet(out)
print(len(d), d["Timestamp"].min(), d["Timestamp"].max(), d["Label"].value_counts().to_dict())
