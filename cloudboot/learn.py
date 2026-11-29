"""Online learning: fine-tune the local detector on attack samples (own or from peers) without breaking it.

Safety: train a COPY, and only swap it in if (a) it detects the new attack samples better and
(b) false positives on held-out local benign traffic do not rise. Otherwise roll back.
Peer data is untrusted, so this guard is what stops a poisoned report from wrecking the model.
Three checks: recall is measured on attack samples held out of training, recall on an `anchor` set of other
attack families must not regress (catches forgetting), and benign FPR is capped against the model's FIRST
measured FPR (det.baseline_fpr), so repeated small rises cannot compound.
"""
import logging
from pathlib import Path
from typing import Dict, List

import numpy as np

from cloudboot.detector import Detector, prep

log = logging.getLogger("cloudboot.learn")

MAX_FPR_RISE = 0.02   # allowed increase in benign false-positive rate, relative to det.baseline_fpr
MAX_ANCHOR_DROP = 0.02  # allowed drop in recall on already-known attack families
EPOCHS = 40
LR = 5e-4


def _rate(det_net, Z: np.ndarray, thr: float) -> float:
    return float((det_net.predict(Z) > thr).mean())


def finetune(det: Detector, attacks: np.ndarray, benign: np.ndarray, weights_out: Path = None,
             anchor: np.ndarray = None) -> Dict:
    """attacks/benign: raw feature matrices (n, n_features); anchor: known attacks of other families.
    Returns a report; det is updated only if accepted."""
    if len(attacks) == 0 or len(benign) < 20:
        return {"accepted": False, "reason": "not enough data"}
    rng = np.random.RandomState(0)
    order = rng.permutation(len(benign))
    hold = benign[order[: max(10, len(benign) // 4)]]      # never trained on: measures false positives
    train_neg = benign[order[len(hold):]]
    if len(attacks) >= 4:                                   # never trained on: measures real generalisation
        k = max(1, len(attacks) // 4)
        test_att, train_att = attacks[:k], attacks[k:]
    else:
        test_att = train_att = attacks
    anchor = anchor if anchor is not None and len(anchor) else None
    Za, Zt, Zh, Zn = (prep(a, det.mean, det.std) for a in (train_att, test_att, hold, train_neg))
    Zc = prep(anchor, det.mean, det.std) if anchor is not None else None

    before = {"attack_recall": _rate(det.net, Zt, det.threshold), "benign_fpr": _rate(det.net, Zh, det.threshold)}
    if Zc is not None:
        before["anchor_recall"] = _rate(det.net, Zc, det.threshold)
    base_fpr = det.baseline_fpr if det.baseline_fpr is not None else before["benign_fpr"]
    cand = det.net.copy()
    # balance so a handful of attack samples are not drowned by benign data
    pos = np.vstack([Za, Zc]) if Zc is not None else Za
    reps = max(1, len(Zn) // max(len(pos), 1))
    X = np.vstack([np.repeat(pos, reps, axis=0), Zn])
    y = np.concatenate([np.ones(len(pos) * reps), np.zeros(len(Zn))])
    cand.fit(X, y, EPOCHS, LR)
    after = {"attack_recall": _rate(cand, Zt, det.threshold), "benign_fpr": _rate(cand, Zh, det.threshold)}
    if Zc is not None:
        after["anchor_recall"] = _rate(cand, Zc, det.threshold)

    if after["attack_recall"] <= before["attack_recall"]:
        reason = "no improvement"
    elif after["benign_fpr"] > base_fpr + MAX_FPR_RISE:
        reason = "false positives rose, rolled back"
    elif Zc is not None and after["anchor_recall"] < before["anchor_recall"] - MAX_ANCHOR_DROP:
        reason = "forgot known attacks, rolled back"
    else:
        reason = "accepted"
    ok = reason == "accepted"
    if ok:
        with det.lock:
            det.net = cand
            det.version += 1
            det.baseline_fpr = base_fpr
        if weights_out:
            weights_out.parent.mkdir(parents=True, exist_ok=True)
            weights_out.write_bytes(det.net.to_bytes())
    return {"accepted": ok, "reason": reason, "before": before, "after": after, "version": det.version, "samples": len(attacks)}
