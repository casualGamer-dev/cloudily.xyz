"""Plots for the shipped detector's confusion matrix and the fine-tune ("healing") guard's effect on a weak family.

    python ai/visualize_healing.py [--family WebDDoS] [--share 8] [--out docs/img]

Reads models/replay_sample.npz (same flows agent-rs's Replay tests use) and the shipped models/cloudboot.bin via
cloudboot.detector.Detector. Writes three PNGs: the whole-set confusion matrix, the target family's confusion matrix
before/after a simulated peer share of `--share` flows, and a before/after recall-per-family bar chart.
"""
import argparse
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudboot.detector import Detector, prep
from cloudboot.learn import finetune

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def confusion_counts(net, det, X, y):
    Z = prep(X, det.mean, det.std)
    pred = (net.predict(Z) > det.threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return np.array([[tn, fp], [fn, tp]])  # rows=actual[benign,attack], cols=pred[benign,attack]


def plot_confusion(ax, cm, title):
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["pred benign", "pred attack"])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["actual benign", "actual attack"])
    ax.set_title(title, fontsize=10)
    total = cm.sum()
    for i in range(2):
        for j in range(2):
            v = cm[i, j]
            ax.text(j, i, f"{v}\n({v/total:.1%})", ha="center", va="center",
                     color="white" if v > total * 0.2 else "black", fontsize=9)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", default="WebDDoS")
    ap.add_argument("--share", type=int, default=8, help="attack flows a peer shares for the fine-tune demo")
    ap.add_argument("--out", default="docs/img")
    args = ap.parse_args()

    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    R = np.load(Path(__file__).resolve().parent.parent / "models" / "replay_sample.npz")
    X, y, family = R["X"], R["y"], R["family"]

    det = Detector()
    print(f"model version {det.version}, threshold {det.threshold}, {len(y)} flows ({int(y.sum())} attack)")

    # 1) whole-set confusion matrix, shipped model
    cm_all = confusion_counts(det.net, det, X, y)
    fig, ax = plt.subplots(figsize=(4, 4))
    plot_confusion(ax, cm_all, f"Shipped model v{det.version} — all families (n={len(y)})")
    fig.tight_layout(); fig.savefig(out / "confusion_all.png", dpi=150); plt.close(fig)

    # 2) before/after confusion matrix on the target weak family
    weak_mask = family == args.family
    weak_X, weak_y = X[weak_mask], y[weak_mask]
    rest_mask = ~weak_mask
    benign = X[rest_mask & (y == 0)]
    anchor = X[rest_mask & (y == 1)]

    cm_before = confusion_counts(det.net, det, weak_X, weak_y)

    det2 = Detector()  # independent copy so "before" plot above is unaffected
    rep = finetune(det2, weak_X[: args.share], benign, anchor=anchor)
    print("finetune report:", {k: v for k, v in rep.items() if k != "samples"})

    fig, axes = plt.subplots(1, 2, figsize=(8, 4))
    plot_confusion(axes[0], cm_before, f"{args.family} BEFORE (v{det.version})")
    if rep["accepted"]:
        cm_after = confusion_counts(det2.net, det2, weak_X, weak_y)
        plot_confusion(axes[1], cm_after, f"{args.family} AFTER (v{det2.version}, +{args.share} shared flows)")
    else:
        axes[1].axis("off")
        axes[1].text(0.5, 0.5, f"update REJECTED:\n{rep['reason']}", ha="center", va="center", fontsize=11, color="firebrick")
    fig.tight_layout(); fig.savefig(out / f"confusion_{args.family.lower()}_healing.png", dpi=150); plt.close(fig)

    # 3) per-family recall, before vs after
    fams = sorted(set(family[y == 1]))
    before_rec, after_rec = [], []
    Zall = prep(X, det.mean, det.std)
    pred_before = det.net.predict(Zall) > det.threshold
    pred_after = det2.net.predict(Zall) > det.threshold if rep["accepted"] else pred_before
    for f in fams:
        m = (y == 1) & (family == f)
        before_rec.append(pred_before[m].mean())
        after_rec.append(pred_after[m].mean())

    fig, ax = plt.subplots(figsize=(9, 4.5))
    xpos = np.arange(len(fams))
    w = 0.38
    ax.bar(xpos - w / 2, before_rec, w, label=f"before (v{det.version})", color="#8aa6c1")
    ax.bar(xpos + w / 2, after_rec, w, label=f"after (v{det2.version if rep['accepted'] else det.version})", color="#2e6f8e")
    ax.set_xticks(xpos); ax.set_xticklabels(fams, rotation=30, ha="right")
    ax.set_ylabel("recall"); ax.set_ylim(0, 1.05)
    ax.set_title(f"Per-family recall before/after fine-tuning on {args.share} shared {args.family} flows")
    ax.legend()
    fig.tight_layout(); fig.savefig(out / "recall_per_family_healing.png", dpi=150); plt.close(fig)

    print(f"wrote {out}/confusion_all.png, {out}/confusion_{args.family.lower()}_healing.png, {out}/recall_per_family_healing.png")


if __name__ == "__main__":
    main()
