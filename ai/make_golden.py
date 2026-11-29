"""Dev tool: record what the reference torch implementation does, so every other implementation (numpy agent, the later Rust
agent) can be checked against it. Writes tests/golden/mlp_golden.npz:
  X, scores        raw replay flows and the torch model's scores for them
  Zb, yb           a prepared training batch and its labels
  p0, g, p1        flat CBM1-order weights before, the gradient of mean BCE (dropout off), and after ONE torch Adam step (lr 5e-4)
"""
import json
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudboot.detector import prep

flat = lambda ts: np.concatenate([t.detach().numpy().ravel() for t in ts]).astype("<f4")

meta = json.loads(Path("models/cloudboot_meta.json").read_text())
mean, std = np.array(meta["mean"], np.float32), np.array(meta["std"], np.float32)
net = nn.Sequential(nn.Linear(45, 128), nn.ReLU(), nn.Dropout(0.1), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, 1))
net.load_state_dict(torch.load("models/cloudboot.pt", map_location="cpu", weights_only=True))
net.eval()

R = np.load("models/replay_sample.npz")
idx = np.random.RandomState(7).permutation(len(R["X"]))[:400]
X, y = R["X"][idx].astype(np.float32), R["y"][idx].astype(np.float32)
Z = prep(X, mean, std)
with torch.no_grad():
    scores = torch.sigmoid(net(torch.from_numpy(Z)).squeeze(1)).numpy()

params = list(net.parameters())
p0 = flat(params)
opt = torch.optim.Adam(params, 5e-4)
Zb, yb = torch.from_numpy(Z[:128]), torch.from_numpy(y[:128])
opt.zero_grad(); nn.BCEWithLogitsLoss()(net(Zb).squeeze(1), yb).backward()
g = flat([p.grad for p in params]); opt.step(); p1 = flat(params)
np.savez_compressed("tests/golden/mlp_golden.npz", X=X, scores=scores, Zb=Z[:128], yb=y[:128], p0=p0, g=g, p1=p1)
print("golden written:", len(X), "flows,", len(p0), "params; positives in batch:", int(y[:128].sum()))
