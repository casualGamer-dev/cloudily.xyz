"""CIC-DDoS2019 loading shared by training and evaluation. Train on *-training, test on *-testing (unseen families)."""
import glob
import os
import numpy as np
import pandas as pd

# Excluded: Header Length columns (int-overflow garbage in this dataset), Avg Packet Size (unreproducible convention), Variance (redundant).
# Features a live flow meter (cloudboot/flowmeter.py) can compute exactly from packet timestamps, sizes and TCP flags.
FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Fwd Packets Length Total", "Bwd Packets Length Total",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd Packets/s", "Bwd Packets/s",
    "Packet Length Min", "Packet Length Max", "Packet Length Mean", "Packet Length Std",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Down/Up Ratio", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
]


def _label(df):
    col = [c for c in df.columns if "label" in c.lower()][0]
    fam = df[col].astype(str)
    return (fam.str.lower() != "benign").astype(np.int64).values, fam.values


def load(split: str, root="data/raw"):
    """split in {'training','testing'} -> X (float32), y (0/1), family (str), source file"""
    Xs, ys, fs, src = [], [], [], []
    for f in sorted(glob.glob(os.path.join(root, f"*-{split}.parquet"))):
        d = pd.read_parquet(f)
        y, fam = _label(d)
        X = d[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32).values
        Xs.append(X); ys.append(y); fs.append(fam); src += [os.path.basename(f).split("-")[0]] * len(y)
    return np.vstack(Xs), np.concatenate(ys), np.concatenate(fs), np.array(src)
