"""Actual numeric diff of the model weights and confusion-matrix counts, before vs after a local fine-tune.
Not a visualization of "it got better" in the abstract -- the real delta per weight array, plus a JSON diff
of the confusion matrix, so a technical reviewer can see exactly what changed and by how much.

    python ai/weight_diff.py [--family WebDDoS] [--share 8] [--out docs/img]
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudboot.detector import Detector, prep
from cloudboot.learn import finetune

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

LAYER_NAMES = ["W1 (128x45)", "b1 (128)", "W2 (64x128)", "b2 (64)", "W3 (1x64)", "b3 (1)"]


def confusion_counts(net, det, X, y):
    Z = prep(X, det.mean, det.std)
    pred = (net.predict(Z) > det.threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", default="WebDDoS")
    ap.add_argument("--share", type=int, default=8)
    ap.add_argument("--out", default="docs/img")
    args = ap.parse_args()
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)

    R = np.load(Path(__file__).resolve().parent.parent / "models" / "replay_sample.npz")
    X, y, family = R["X"], R["y"], R["family"]
    features = list(R["features"]) if "features" in R else json.loads((Path("models/cloudboot_meta.json")).read_text())["features"]

    weak_mask = family == args.family
    weak_X, weak_y = X[weak_mask], y[weak_mask]
    rest_mask = ~weak_mask
    benign = X[rest_mask & (y == 0)]
    anchor = X[rest_mask & (y == 1)]

    before = Detector()
    after = Detector()
    rep = finetune(after, weak_X[: args.share], benign, anchor=anchor)
    if not rep["accepted"]:
        print("fine-tune rejected:", rep["reason"]); return

    # ---- 1) weight diff, per array, exact numbers
    print(f"=== weight diff: v{before.version} -> v{after.version}, {args.share} shared {args.family} flows ===")
    print(f"{'layer':<14} {'shape':<12} {'n_params':>9} {'mean|d|':>12} {'max|d|':>12} {'%changed>1e-6':>14}")
    diff_summary = []
    for name, wb, wa in zip(LAYER_NAMES, before.net.p, after.net.p):
        d = np.abs(wa - wb)
        n = d.size
        pct_changed = float((d > 1e-6).mean() * 100)
        row = {"layer": name, "n_params": int(n), "mean_abs_diff": float(d.mean()), "max_abs_diff": float(d.max()), "pct_changed": pct_changed}
        diff_summary.append(row)
        print(f"{name:<14} {str(wb.shape):<12} {n:>9} {d.mean():>12.6f} {d.max():>12.6f} {pct_changed:>13.1f}%")

    # ---- 2) which INPUT features moved the most (W1 columns = input features)
    dW1 = np.abs(after.net.p[0] - before.net.p[0])  # (128, 45)
    per_feature = dW1.mean(axis=0)  # mean over the 128 hidden units, per input feature
    order = np.argsort(-per_feature)
    print(f"\n=== top 10 input features by W1 change (mean |dweight| over 128 hidden units) ===")
    for i in order[:10]:
        print(f"  {features[i]:<28} {per_feature[i]:.6f}")
    print(f"\n=== bottom 5 (least changed -- expect the 9 masked TCP features here) ===")
    for i in order[-5:]:
        print(f"  {features[i]:<28} {per_feature[i]:.6f}")

    # ---- 3) confusion matrix diff, exact counts, before vs after
    cm_before = confusion_counts(before.net, before, weak_X, weak_y)
    cm_after = confusion_counts(after.net, after, weak_X, weak_y)
    cm_diff = {k: cm_after[k] - cm_before[k] for k in cm_before}
    print(f"\n=== confusion matrix diff on {args.family} (n={len(weak_y)}) ===")
    print(f"{'':<6}{'before':>8}{'after':>8}{'delta':>8}")
    for k in ("TP", "FP", "TN", "FN"):
        print(f"{k:<6}{cm_before[k]:>8}{cm_after[k]:>8}{cm_diff[k]:>+8}")

    report = {
        "versions": {"before": before.version, "after": after.version},
        "share": args.share, "family": args.family,
        "weight_diff": diff_summary,
        "top_feature_shifts": [{"feature": features[i], "mean_abs_dW1": float(per_feature[i])} for i in order[:10]],
        "confusion_before": cm_before, "confusion_after": cm_after, "confusion_delta": cm_diff,
        "finetune_report": {k: v for k, v in rep.items() if k != "samples"},
    }
    (out / f"weight_diff_{args.family.lower()}.json").write_text(json.dumps(report, indent=2))
    print(f"\nwrote {out}/weight_diff_{args.family.lower()}.json")

    # ---- 4) heatmap image of per-feature W1 change (the visual version of the table above)
    fig, ax = plt.subplots(figsize=(10, 4))
    idx = np.arange(len(features))
    colors = ["#c0392b" if i < 10 else "#2e6f8e" for i in np.argsort(-per_feature).argsort()]
    ax.bar(idx, per_feature, color=colors)
    ax.set_xticks(idx); ax.set_xticklabels(features, rotation=75, ha="right", fontsize=7)
    ax.set_ylabel("mean |d W1| over 128 hidden units")
    ax.set_title(f"Which input features' weights moved after learning {args.share} {args.family} flows (red = top 10)")
    fig.tight_layout(); fig.savefig(out / f"weight_diff_{args.family.lower()}.png", dpi=150); plt.close(fig)
    print(f"wrote {out}/weight_diff_{args.family.lower()}.png")


if __name__ == "__main__":
    main()
