"""Build models/replay_sample.npz: a small, balanced sample of REAL CIC-DDoS2019 test flows for the demo sensor.

Run once after data/raw is present:  python ai/make_replay.py
"""
import sys

import numpy as np

sys.path.insert(0, ".")
from ai.data_v2 import FEATURES, load

X, y, fam, _ = load("testing")
rng = np.random.RandomState(7)
keep = []
for label in (0, 1):
    for f in sorted(set(fam[y == label])):
        idx = np.where((y == label) & (fam == f))[0]
        keep += list(rng.choice(idx, min(len(idx), 200 if label else 1500), replace=False))
keep = np.array(sorted(keep))
np.savez_compressed("models/replay_sample.npz", X=X[keep], y=y[keep], family=fam[keep].astype(str), features=np.array(FEATURES))
print("saved", len(keep), "flows,", int(y[keep].sum()), "attack")
