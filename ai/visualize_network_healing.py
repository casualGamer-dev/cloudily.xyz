"""Shows the NETWORK-level healing effect, not just one node's local fine-tune: one node learns an attack,
the chain's FedAvg (the real aggregator.fedavg, not a reimplementation) folds that into the global model, and a
second node that never saw the attack still gets better at it after adopting the global model.

    python ai/visualize_network_healing.py [--family WebDDoS] [--share 8] [--out docs/img]

This is the demo-able version of "self-healing propagates across the network" that doesn't need a new
self-reported accuracy/baseline system on chain: it's exactly what aggregator.py + the contract already do today.
"""
import argparse
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudboot.detector import Detector, prep
from cloudboot.learn import finetune
from aggregator import fedavg, MAX_WEIGHT

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def rate(net, det, X, y, want=1):
    Z = prep(X, det.mean, det.std)
    pred = (net.predict(Z) > det.threshold).astype(int)
    mask = y == want
    return float((pred[mask] == want).mean()) if mask.any() else float("nan")


def fpr(net, det, benign_X):
    Z = prep(benign_X, det.mean, det.std)
    pred = (net.predict(Z) > det.threshold).astype(int)
    return float(pred.mean())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", default="WebDDoS")
    ap.add_argument("--share", type=int, default=8)
    ap.add_argument("--out", default="docs/img")
    args = ap.parse_args()

    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    R = np.load(Path(__file__).resolve().parent.parent / "models" / "replay_sample.npz")
    X, y, family = R["X"], R["y"], R["family"]

    weak_mask = family == args.family
    weak_X, weak_y = X[weak_mask], y[weak_mask]
    rest_mask = ~weak_mask
    benign = X[rest_mask & (y == 0)]
    anchor = X[rest_mask & (y == 1)]

    # --- baseline: the model as shipped, before anyone sees this attack family
    base = Detector()
    r_base = rate(base.net, base, weak_X, weak_y)
    f_base = fpr(base.net, base, benign)

    # --- Node A: sees `--share` real attack flows directly, fine-tunes locally (this IS the existing guard, unmodified)
    node_a = Detector()
    rep = finetune(node_a, weak_X[: args.share], benign, anchor=anchor)
    if not rep["accepted"]:
        print("local fine-tune was rejected:", rep["reason"]); return
    r_a = rate(node_a.net, node_a, weak_X, weak_y)
    f_a = fpr(node_a.net, node_a, benign)
    print(f"Node A (local healing): recall {r_base:.1%} -> {r_a:.1%}, benign FPR {f_base:.1%} -> {f_a:.1%}")

    # --- Node B: never sees this attack family at all, stays on the shipped baseline
    node_b = Detector()

    # --- the chain + aggregator step: real fedavg() from aggregator.py, weighted by each node's declared sample count
    weight_a = min(args.share, MAX_WEIGHT)   # Node A declares what it actually trained on
    weight_b = 50                             # Node B's ordinary traffic volume, unrelated to this attack
    global_net = fedavg([node_a.net, node_b.net], [weight_a, weight_b])

    # --- Node B adopts the global model (as agent-rs's updater/chain-sync path does) -- it never locally trained on this family
    r_b_before = rate(node_b.net, node_b, weak_X, weak_y)
    r_b_after = rate(global_net, node_b, weak_X, weak_y)
    f_b_after = fpr(global_net, node_b, benign)
    print(f"Node B (never saw {args.family}): recall {r_b_before:.1%} -> {r_b_after:.1%} after adopting the global model, "
          f"benign FPR {f_base:.1%} -> {f_b_after:.1%}")

    # --- chart: recall on the unseen family, three states
    labels = ["shipped\nbaseline", "Node A\n(local fine-tune)", "Node B before\n(no exposure)", "Node B after\n(adopts global model)"]
    vals = [r_base, r_a, r_b_before, r_b_after]
    colors = ["#9aa7b4", "#2e6f8e", "#c1584a", "#3f9142"]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.bar(labels, vals, color=colors)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.1%}", ha="center", fontsize=10)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel(f"recall on {args.family}")
    ax.set_title(f"Network-level healing: Node B never saw a {args.family} flow,\nbut inherits Node A's learning through FedAvg")
    fig.tight_layout(); fig.savefig(out / f"network_healing_{args.family.lower()}.png", dpi=150); plt.close(fig)
    print(f"wrote {out}/network_healing_{args.family.lower()}.png")


if __name__ == "__main__":
    main()
