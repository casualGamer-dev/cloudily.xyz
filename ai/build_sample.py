"""Stream the CIC-DDoS2019 CSVs out of their zips and keep a bounded sample: ALL benign rows, up to CAP rows per attack label (uniform random, exact duplicates dropped).

    python ai/build_sample.py data/cic/csvs/CSV-01-12.zip data/cic/train_sample.npz 500000
    python ai/build_sample.py data/cic/csvs/CSV-03-11.zip data/cic/test_sample.npz 100000

Output npz: X (float32, the 45 raw features in ai.data_v2.FEATURES order, inf/nan -> 0 like the training loader), y (0 benign / 1 attack), label (str).
Nothing is unpacked to disk; memory stays at about CAP x labels x 45 floats.
"""
import sys
import zipfile

import numpy as np
import pandas as pd

sys.path.insert(0, ".")
from ai.data_v2 import FEATURES
from ai.parity_check import RENAME

zpath, out, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
rng = np.random.default_rng(42)
keep = {}   # label -> (keys, X)


def add(label, X):
    keys = rng.random(len(X))
    if label in keep:
        k0, X0 = keep[label]
        keys, X = np.concatenate([k0, keys]), np.vstack([X0, X])
    if label != "BENIGN" and len(X) > cap:
        idx = np.argpartition(keys, cap)[:cap]
        keys, X = keys[idx], X[idx]
    keep[label] = (keys, X)


zf = zipfile.ZipFile(zpath)
for info in zf.infolist():
    if not info.filename.endswith(".csv") or "lock" in info.filename:
        continue
    print("reading", info.filename, round(info.file_size / 1e9, 1), "GB", flush=True)
    with zf.open(info) as f:
        for ch in pd.read_csv(f, chunksize=500_000, low_memory=False):
            ch.columns = [c.strip() for c in ch.columns]
            ch = ch.rename(columns=RENAME)
            lab = ch["Label"].astype(str).str.strip()
            X = ch[FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32).values
            for L in lab.unique():
                add(L, X[(lab == L).values])
    print({k: len(v[1]) for k, v in keep.items()}, flush=True)

Xs, ys, ls = [], [], []
for L, (_, X) in keep.items():
    X = np.unique(X, axis=0)               # exact duplicates carry no information
    Xs.append(X); ys.append(np.full(len(X), 0 if L == "BENIGN" else 1, np.int64)); ls.append(np.full(len(X), L))
np.savez_compressed(out, X=np.vstack(Xs), y=np.concatenate(ys), label=np.concatenate(ls))
print("saved", out, {L: len(x) for L, x in zip([k for k in keep], Xs)})
