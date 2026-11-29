"""Train the CloudBoot detector (MLP, fine-tunable by peers). Writes models/cloudboot.pt (torch, dev only) + models/cloudboot.bin (what agents load) + models/cloudboot_meta.json."""
import json
import sys
import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import precision_score, recall_score, roc_auc_score

sys.path.insert(0, ".")
from ai.data_v2 import FEATURES, load

SEED = 42


def prep(X, mean=None, std=None):
    """signed log1p tames the heavy tails (bytes/s, IATs span many orders of magnitude), then standardize."""
    Z = np.sign(X) * np.log1p(np.abs(X))
    if mean is None:
        mean, std = Z.mean(0), Z.std(0) + 1e-6
    return ((Z - mean) / std).astype(np.float32), mean, std


def make_net(n):
    return nn.Sequential(nn.Linear(n, 128), nn.ReLU(), nn.Dropout(0.1), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, 1))


def evaluate(net, Z, y, family=None, thr=0.5):
    """`family` must be the per-row attack LABEL (data_v2.load()'s 3rd return), not its 4th return
    (source file) - a source file can hold more than one label (e.g. CIC-DDoS2019's testing-day
    files mix benign in with each attack type, and some labels share a file with others), so grouping
    by file silently drops any label that never gets its own file out of the per-family breakdown."""
    net.eval()
    with torch.no_grad():
        p = torch.sigmoid(net(torch.from_numpy(Z)).squeeze(1)).numpy()
    pr = p > thr
    out = {"auc": float(roc_auc_score(y, p)), "precision": float(precision_score(y, pr)), "recall": float(recall_score(y, pr)),
           "fpr": float(((pr == 1) & (y == 0)).sum() / max((y == 0).sum(), 1)), "n": int(len(y))}
    if family is not None:
        out["per_family"] = {s: {"recall": float(recall_score(y[family == s], pr[family == s], zero_division=0)),
                                 "fpr": float(((pr[family == s] == 1) & (y[family == s] == 0)).sum() / max((y[family == s] == 0).sum(), 1)),
                                 "n": int((family == s).sum())}
                             for s in sorted(set(family[y == 1]))}  # attack labels only; "BENIGN" isn't a family
    return out


def main(epochs=6):
    torch.manual_seed(SEED); np.random.seed(SEED)
    Xtr, ytr, _, _ = load("training")
    Xte, yte, famte, _ = load("testing")
    Ztr, mean, std = prep(Xtr)
    Zte, _, _ = prep(Xte, mean, std)
    net = make_net(Ztr.shape[1])
    opt = torch.optim.AdamW(net.parameters(), 1e-3, weight_decay=1e-4)
    w = torch.tensor((ytr == 0).sum() / max((ytr == 1).sum(), 1))  # class balance
    lossf = nn.BCEWithLogitsLoss(pos_weight=w)
    X_t, y_t = torch.from_numpy(Ztr), torch.from_numpy(ytr.astype(np.float32))
    for ep in range(epochs):
        net.train()
        perm = torch.randperm(len(X_t))
        for i in range(0, len(perm), 512):
            b = perm[i:i + 512]
            opt.zero_grad(); lossf(net(X_t[b]).squeeze(1), y_t[b]).backward(); opt.step()
        if True:
            print(ep + 1, evaluate(net, Zte, yte))
    res = evaluate(net, Zte, yte, famte)
    print(json.dumps(res, indent=1))
    torch.save(net.state_dict(), "models/cloudboot.pt")
    from ai.convert_model import to_cbm1
    open("models/cloudboot.bin", "wb").write(to_cbm1(net.state_dict()))
    json.dump({"features": FEATURES, "mean": mean.tolist(), "std": std.tolist(), "threshold": 0.5,
               "train": "CIC-DDoS2019 *-training", "test": "CIC-DDoS2019 *-testing (unseen families)", "metrics": res, "version": 1},
              open("models/cloudboot_meta.json", "w"), indent=1)


if __name__ == "__main__":
    main()
