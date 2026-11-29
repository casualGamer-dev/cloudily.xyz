//! Online learning: fine-tune the local detector on attack samples (own or from peers) without breaking it (port of cloudboot/learn.py).
//!
//! Safety: train a COPY and only adopt it if (a) it detects held-out attack samples better, (b) recall on an `anchor` set of other attack families
//! does not regress (catches forgetting), and (c) benign false positives on held-out local traffic do not rise past the model's FIRST measured
//! rate plus a margin (so repeated small rises cannot compound). Peer data is untrusted: this guard is what stops a poisoned report from wrecking the model.

use crate::detector::{prep, Detector};
use crate::engine::Features;
use crate::model::{Mlp, Rng};

pub const MAX_FPR_RISE: f32 = 0.02;
pub const MAX_ANCHOR_DROP: f32 = 0.02;
/// Fewer attack flows than this cannot be split into a training part and a held-out part, so recall would be measured on the data it trained on ("0% -> 100%").
pub const MIN_ATTACKS: usize = 8;
pub const COOLDOWN_SECS: u64 = 6 * 3600; // after an accepted update the model rests: one detection burst must not bump the version many times
pub const EPOCHS: usize = 40;
pub const LR: f32 = 5e-4;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Rates {
    pub attack_recall: f32,
    pub benign_fpr: f32,
    pub anchor_recall: Option<f32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub accepted: bool,
    pub reason: String,
    pub before: Rates,
    pub after: Rates,
    pub samples: usize,
}

fn rate(net: &Mlp, z: &[f32], thr: f32) -> f32 {
    let n = z.len() / net.n_in;
    if n == 0 {
        return 0.0;
    }
    net.predict(z, n).iter().filter(|&&p| p > thr).count() as f32 / n as f32
}

fn raw(rows: &[Features]) -> Vec<f32> {
    rows.iter().flat_map(|r| r.iter().map(|&x| x as f32)).collect()
}

fn rows_of(z: &[f32], n_in: usize, idx: &[usize]) -> Vec<f32> {
    idx.iter().flat_map(|&i| z[i * n_in..(i + 1) * n_in].iter().copied()).collect()
}

/// Returns the report and, when accepted, the new network. `baseline_fpr` is the detector's first measured benign FPR (None before the first accepted update).
pub fn finetune(det: &Detector, baseline_fpr: Option<f32>, attacks: &[Features], benign: &[Features], anchor: &[Features]) -> (Report, Option<Mlp>) {
    let reject = |reason: &str| (Report { accepted: false, reason: reason.into(), before: Rates::default(), after: Rates::default(), samples: attacks.len() }, None);
    if attacks.len() < MIN_ATTACKS || benign.len() < 20 {
        return reject("not enough data");
    }
    let n_in = det.net.n_in;
    let z = |rows: &[Features]| prep(&raw(rows), &det.mean, &det.std);
    let (zb, za_all) = (z(benign), z(attacks));
    let mut order: Vec<usize> = (0..benign.len()).collect();
    Rng::new(0).shuffle(&mut order);
    let n_hold = 10.max(benign.len() / 4);
    let zh = rows_of(&zb, n_in, &order[..n_hold]); // never trained on: measures false positives
    let zn = rows_of(&zb, n_in, &order[n_hold..]);
    let k = attacks.len() / 4; // never trained on: measures real generalisation (>= 2 because of MIN_ATTACKS)
    let (zt, za) = (za_all[..k * n_in].to_vec(), za_all[k * n_in..].to_vec());
    let zc = (!anchor.is_empty()).then(|| z(anchor));

    let thr = det.threshold;
    let mut before = Rates { attack_recall: rate(&det.net, &zt, thr), benign_fpr: rate(&det.net, &zh, thr), anchor_recall: None };
    before.anchor_recall = zc.as_ref().map(|c| rate(&det.net, c, thr));
    let base_fpr = baseline_fpr.unwrap_or(before.benign_fpr);

    // balance so a handful of attack samples are not drowned by benign data
    let pos: Vec<f32> = za.iter().chain(zc.iter().flatten()).copied().collect();
    let n_pos = pos.len() / n_in;
    let reps = 1.max((zn.len() / n_in) / n_pos.max(1));
    let mut x: Vec<f32> = Vec::with_capacity(pos.len() * reps + zn.len());
    for _ in 0..reps {
        x.extend_from_slice(&pos);
    }
    x.extend_from_slice(&zn);
    let mut y = vec![1f32; n_pos * reps];
    y.extend(std::iter::repeat(0f32).take(zn.len() / n_in));
    let mut cand = det.net.clone();
    cand.fit(&x, &y, EPOCHS, LR, 128, 0.1, 1);

    let mut after = Rates { attack_recall: rate(&cand, &zt, thr), benign_fpr: rate(&cand, &zh, thr), anchor_recall: None };
    after.anchor_recall = zc.as_ref().map(|c| rate(&cand, c, thr));
    let reason = if after.attack_recall <= before.attack_recall {
        "no improvement"
    } else if after.benign_fpr > base_fpr + MAX_FPR_RISE || after.benign_fpr > before.benign_fpr + MAX_FPR_RISE {
        // the second term compares on the same held-out flows: a baseline measured on another pool must not let one update raise false positives by several points
        "false positives rose, rolled back"
    } else if matches!((after.anchor_recall, before.anchor_recall), (Some(a), Some(b)) if a < b - MAX_ANCHOR_DROP) {
        "forgot known attacks, rolled back"
    } else {
        "accepted"
    };
    let ok = reason == "accepted";
    (Report { accepted: ok, reason: reason.into(), before, after, samples: attacks.len() }, ok.then_some(cand))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::Replay;
    use std::path::PathBuf;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    fn setup() -> (Detector, Replay) {
        (
            Detector::load(&root().join("models/cloudboot.bin"), &root().join("models/cloudboot_meta.json")).unwrap(),
            Replay::load(&root().join("models/replay_sample.cbr")).unwrap(),
        )
    }

    #[test]
    fn replay_matches_the_python_sample() {
        let (_, r) = setup();
        assert_eq!(r.len(), 3551);
        assert_eq!(r.families().len(), 11); // every attack family, no "Benign"
        assert!(r.families().contains(&"Syn".to_string()) && !r.families().contains(&"Benign".to_string()));
        assert_eq!(r.first(false, None, 2000).len(), 1500);
    }

    #[test]
    fn finetune_learns_real_attack() {
        let (det, r) = setup();
        // a family the shipped model is WEAK on (it detects most of the others from training): learning a new attack is only visible there
        let weak = r.first(true, Some("WebDDoS"), 8);
        let (rep, net) = finetune(&det, None, &weak, &r.first(false, None, 600), &[]);
        assert!(rep.accepted, "{rep:?}");
        assert!(rep.after.attack_recall > rep.before.attack_recall);
        assert!(net.is_some());
    }

    #[test]
    fn poisoned_report_is_rejected() {
        // a malicious peer labels benign-looking traffic as attack: the guard must refuse to adopt that model
        let (det, r) = setup();
        let benign = r.first(false, None, 2000);
        let (rep, net) = finetune(&det, None, &benign[..60], &benign[60..660], &[]);
        assert!(!rep.accepted && net.is_none(), "{rep:?}");
    }

    #[test]
    fn needs_enough_data_and_respects_the_anchor() {
        let (det, r) = setup();
        assert_eq!(finetune(&det, None, &[], &r.first(false, None, 100), &[]).0.reason, "not enough data");
        // too few attack flows to hold any out: recall would be measured on what it trained on
        assert_eq!(finetune(&det, None, &r.first(true, Some("WebDDoS"), MIN_ATTACKS - 1), &r.first(false, None, 600), &[]).0.reason, "not enough data");
        assert_eq!(finetune(&det, None, &r.first(true, Some("Syn"), 8), &r.first(false, None, 10), &[]).0.reason, "not enough data");
        // with an anchor of other families, an accepted update must keep their recall (or be rejected as forgetting)
        let anchor: Vec<Features> = r.families().iter().filter(|f| f.as_str() != "Syn").flat_map(|f| r.first(true, Some(f), 10)).collect();
        let (rep, _) = finetune(&det, None, &r.first(true, Some("Syn"), 8), &r.first(false, None, 600), &anchor);
        assert!(rep.before.anchor_recall.is_some() && rep.after.anchor_recall.is_some());
        if rep.accepted {
            assert!(rep.after.anchor_recall.unwrap() >= rep.before.anchor_recall.unwrap() - MAX_ANCHOR_DROP);
        }
    }
}
