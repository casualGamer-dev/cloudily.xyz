"""Train the detector on a sampled CIC-DDoS2019 training day PLUS real benign flows from our own meter, with the 9 features CICFlowMeter gets wrong on TCP masked out.

    python ai/train_v3.py --out models/candidate [--board data/benign_board.csv ...] [--epochs 6]

Inputs : data/cic/train_sample.npz, data/cic/test_sample.npz (ai/build_sample.py), board CSVs written by `cloudily-agent sniff --dump` (all benign by construction).
Masking: the 9 feature columns are zeroed in the data AND given mean 0 / std 1e9 in the metadata, so any value an agent computes for them becomes ~0 before the network
         (no agent code change, and fine-tuning on a node cannot revive them).
Writes : <out>/cloudboot.bin (CBM1), cloudboot_meta.json (version 2), and prints per-family recall / FPR on the unseen testing day and FPR on held-out real flows.
"""
import argparse
import json
import sys
import tomllib
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import roc_auc_score

sys.path.insert(0, ".")
from ai.convert_model import to_cbm1
from ai.data_v2 import FEATURES

MASKED = ["SYN Flag Count", "FIN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
          "Fwd PSH Flags", "Packet Length Mean", "Packet Length Std"]
MASK_IDX = [FEATURES.index(f) for f in MASKED]
SEED = 42


def prep(X, mean, std):
    Z = np.sign(X) * np.log1p(np.abs(X))
    return ((Z - mean) / std).astype(np.float32)


def load_board(paths):
    parts = [pd.read_csv(p)[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32).values for p in paths]
    return parts


def make_net(n):
    return nn.Sequential(nn.Linear(n, 128), nn.ReLU(), nn.Dropout(0.1), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, 1))


def scores(net, Z):
    net.eval()
    with torch.no_grad():
        return torch.cat([torch.sigmoid(net(torch.from_numpy(Z[i:i + 65536])).squeeze(1)) for i in range(0, len(Z), 65536)]).numpy()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="models/candidate")
    ap.add_argument("--board", nargs="*", default=["data/benign_board.csv"])
    ap.add_argument("--holdout-board", nargs="*", default=[], help="real benign captures used ONLY for measuring FPR")
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--board-weight", type=float, default=20.0)
    ap.add_argument("--attack-weight", type=float, default=1.0, help="total attack weight relative to total benign weight")
    ap.add_argument("--labels", help="data/labels/labels.parquet from ai/label_sources.py: adds the recorded server flows (benign and unknown, never attack/suspect/own/excluded) to training")
    ap.add_argument("--vps-flows", default="data/vps/flows")
    ap.add_argument("--labels-config", default="ai/labels.toml", help="weights: benign, unknown, hard_negative_boost")
    ap.add_argument("--holdout-day", help="UTC date (YYYY-MM-DD) of recorded flows NEVER trained on: the honest live test")
    ap.add_argument("--model-version", type=int, default=2)
    a = ap.parse_args()
    torch.manual_seed(SEED); np.random.seed(SEED)

    tr = np.load("data/cic/train_sample.npz"); te = np.load("data/cic/test_sample.npz")
    Xtr, ytr, ltr = tr["X"].copy(), tr["y"], tr["label"]
    Xte, yte, lte = te["X"].copy(), te["y"], te["label"]
    boards = load_board(a.board)
    # the first 70% of every training capture (flows are in time order) trains, the rest is held out; separate --holdout-board files are never trained on
    btr = np.vstack([b[: int(len(b) * 0.7)] for b in boards]); bva = [b[int(len(b) * 0.7):] for b in boards]
    bva += load_board(a.holdout_board)
    bva = np.vstack(bva)
    for M in (Xtr, Xte, btr, bva):
        M[:, MASK_IDX] = 0
    X = np.vstack([Xtr, btr]); y = np.concatenate([ytr, np.zeros(len(btr), np.int64)])
    w = np.ones(len(X), np.float32); w[len(Xtr):] = a.board_weight
    Xh = Xa = np.zeros((0, 45), np.float32)                  # held-out normal flows of the recorded server / its real attackers (evaluation only)
    live_info = {}
    if a.labels:
        from ai import label_sources as LS
        wcfg = tomllib.loads(Path(a.labels_config).read_text())["weights"]
        fl = LS.load_flows(a.vps_flows).merge(pd.read_parquet(a.labels)[["file", "row", "label"]], on=["file", "row"], how="left")
        fl["label"] = fl["label"].fillna("unknown")
        Xv = fl[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0).astype(np.float32).values
        Xv[:, MASK_IDX] = 0
        hold = (fl.day == a.holdout_day).values if a.holdout_day else np.zeros(len(fl), bool)
        normal = fl.label.isin(["benign", "unknown"]).values
        use = normal & ~hold                                  # attack, suspect, own and excluded flows are never trained on
        wv = np.where(fl.label == "benign", wcfg["benign"], wcfg["unknown"]).astype(np.float32)
        mistake = ((fl.score > 0.5) & (fl.day != LS.LEGACY) & (fl.label == "benign")).values   # the shipped model flagged a source confirmed benign: a hard negative
        wv = np.where(mistake, wv * wcfg["hard_negative_boost"], wv)
        X = np.vstack([X, Xv[use]]); y = np.concatenate([y, np.zeros(use.sum(), np.int64)]); w = np.concatenate([w, wv[use]])
        Xh, Xa = Xv[hold & normal], Xv[(fl.label == "attack").values]
        live_info = {"vps_flows_trained_on": int(use.sum()), "benign": int((use & (fl.label == "benign").values).sum()), "unknown": int((use & (fl.label == "unknown").values).sum()),
                     "hard_negatives": int((mistake & use).sum()), "holdout_day": a.holdout_day, "holdout_flows": int(len(Xh)), "real_attack_flows": int(len(Xa)),
                     "real_attack_sources": int(fl[fl.label == "attack"].src.nunique())}
        print("recorded server flows:", live_info)
    n_ben = w[y == 0].sum(); n_att = w[y == 1].sum()
    w[y == 1] *= a.attack_weight * n_ben / n_att
    print(f"train rows {len(X)}: benign CIC {(ytr == 0).sum()} + real {len(btr)} (x{a.board_weight}) | attacks {(ytr == 1).sum()} | held-out real benign flows {len(bva)}")

    Z = np.sign(X) * np.log1p(np.abs(X))
    mean, std = Z.mean(0), Z.std(0) + 1e-6
    mean[MASK_IDX], std[MASK_IDX] = 0.0, 1e9
    Ztr = ((Z - mean) / std).astype(np.float32); del Z
    Zte, Zbv = prep(Xte, mean, std), prep(bva, mean, std)

    net = make_net(Ztr.shape[1])
    opt = torch.optim.AdamW(net.parameters(), 1e-3, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, a.epochs)
    Xt, yt, wt = torch.from_numpy(Ztr), torch.from_numpy(y.astype(np.float32)), torch.from_numpy(w)
    for ep in range(a.epochs):
        net.train()
        perm = torch.randperm(len(Xt))
        for i in range(0, len(perm), 1024):
            b = perm[i:i + 1024]
            loss = (nn.functional.binary_cross_entropy_with_logits(net(Xt[b]).squeeze(1), yt[b], reduction="none") * wt[b]).sum() / wt[b].sum()
            opt.zero_grad(); loss.backward(); opt.step()
        sched.step()
        p = scores(net, Zte); pb = scores(net, Zbv)
        print(f"epoch {ep + 1}: test AUC {roc_auc_score(yte, p):.4f} recall {(p[yte == 1] > .5).mean():.3f} FPR(CIC benign) {(p[yte == 0] > .5).mean():.4f} | held-out real benign FPR {(pb > .5).mean():.4f} ({(pb > .5).sum()}/{len(pb)})", flush=True)

    p = scores(net, Zte)
    per = {L: float((p[lte == L] > .5).mean()) for L in sorted(set(lte)) if L != "BENIGN"}
    res = {"auc": float(roc_auc_score(yte, p)), "recall": float((p[yte == 1] > .5).mean()), "fpr": float((p[yte == 0] > .5).mean()), "n": int(len(yte)),
           "real_benign_fpr": float((scores(net, Zbv) > .5).mean()), "real_benign_n": int(len(bva)),
           "per_family": {L: {"recall": r, "n": int((lte == L).sum())} for L, r in per.items()}}
    if a.labels:
        for name, M in (("holdout_day_normal", Xh), ("real_attack", Xa)):
            if len(M):
                live_info[name + "_flagged_pct"] = round(100 * float((scores(net, prep(M, mean, std)) > .5).mean()), 3)
        res["live"] = live_info
        print("LIVE:", live_info)
    print(json.dumps(res, indent=1))
    import pathlib
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / "cloudboot.bin").write_bytes(to_cbm1({k: v.cpu() for k, v in net.state_dict().items()}))
    json.dump({"features": FEATURES, "mean": mean.tolist(), "std": std.tolist(), "threshold": 0.5, "masked_features": MASKED,
               "train": "CIC-DDoS2019 01-12 (sampled) + real benign flows from our meter" + (" + labelled recordings from the VPS" if a.labels else ""), "test": "CIC-DDoS2019 03-11 (unseen day)", "metrics": res, "version": a.model_version},
              open(out / "cloudboot_meta.json", "w"), indent=1)
    print("wrote", out)


if __name__ == "__main__":
    main()
