# Model card: cloudily detector (CBM1, v2) and its federated learning loop

Written 2026-11-29 for technical review. Every number comes from a file in this repository (named beside it); anything not measured is marked as such.

## 1. What it is
A small feed-forward network that scores one **network flow** (a connection's packet statistics) as attack or benign. It runs on every node, on CPU, inside a static Rust binary. Nodes adapt it locally, share what they learn through a signed ledger, and an aggregator merges model weights between nodes (FedAvg).

| Item | Value | Source |
|---|---|---|
| Task | Binary classification of a flow: attack (DDoS family) vs benign | `ai/train_v3.py` |
| Architecture | MLP 45 -> 128 -> 64 -> 1, ReLU, dropout 0.1 on the first hidden layer (training only), sigmoid output | `docs/MODEL_FORMAT.md` |
| Parameters | 14,209 (56,840 bytes as float32 + a 4-byte magic) | `docs/MODEL_FORMAT.md` |
| Compute | about 14,000 multiply-adds per flow | derived: 45x128 + 128x64 + 64 |
| Decision threshold | 0.5 (fixed, same for every node) | `models/cloudboot_meta.json` |
| Format | `CBM1`: raw little-endian float32, no pickle or header, so a peer's file cannot execute code; readers reject a wrong length, wrong magic, NaN or infinity | `docs/MODEL_FORMAT.md` |
| Shipped version | 2 (a node's own version counter then rises with every accepted local update) | `models/cloudboot_meta.json` |

## 2. Input features
45 flow statistics (CICFlowMeter style): durations, packet and byte counts per direction, packet-length min/max/mean/std, inter-arrival-time statistics, rates, TCP flag counts, down/up ratio. The agent computes them itself from raw packets (`flowmeter.rs`); parity with a Python reference is tested to float tolerance (`tests/ref_flowmeter.py`, golden files).

Preprocessing: `z = sign(x) * log1p(|x|)` (heavy tails: bytes/s and inter-arrival times span many orders of magnitude), then `(z - mean) / std` with the training mean and std stored in the model metadata.

**Nine masked features.** SYN, FIN, RST, PSH, ACK and URG flag counts, Fwd PSH flags, packet-length mean and std are zeroed in training and given mean 0 / std 1e9 in the metadata, so whatever a node computes for them becomes about 0 before the network. Reason: the benchmark's flow meter computes these wrongly for TCP, so a model that learned them looked good on the benchmark and flagged ordinary TCP on real machines (27% of benign flows in the first live measurement, `STATUS.md`). Masking in the metadata means no agent change is needed and local fine-tuning cannot revive them. Cost: SYN floods lose their strongest cue (section 5).

## 3. Training data and procedure (v2)
- Attack data: a sample of CIC-DDoS2019 day 01-12 (all benign rows, a capped uniform sample per attack label, exact duplicates dropped), built by `ai/build_sample.py`.
- Real benign data: flows recorded by our own flow meter on a real board (`cloudily-agent sniff --dump`), weighted 20x because they are few and the benchmark's benign class is not what a server sees. The first 70% of each capture trains, the rest is held out for false-positive measurement.
- Optimiser: AdamW, learning rate 1e-3, weight decay 1e-4, batch 512, 6 epochs, per-sample weighted binary cross-entropy, seed 42 (`ai/train_v3.py`).
- Test data: CIC-DDoS2019 day 03-11, never trained on (`models/cloudboot_meta.json`: "unseen day"). It contains attack types that are rare or absent in the training day, which is why per-family recall varies so much.

## 4. Evaluation (offline, unseen test day, 103,657 flows)
Source: `demo/model_report.json`, produced by `scripts/make_demo_report.py`; open `demo/model_report.html` for the confusion matrices and curves.

| Metric | v2 (shipped) | Node snapshot v7 (self-learned) |
|---|---|---|
| Accuracy | 0.8964 | 0.8949 |
| Balanced accuracy | 0.9144 | 0.9002 |
| Precision | 0.9937 | 0.9482 |
| Recall | 0.8374 | 0.8775 |
| Specificity | 0.9914 | 0.9230 |
| False positive rate | 0.0086 | 0.0770 |
| F1 | 0.9088 | 0.9115 |
| MCC | 0.8066 | 0.7863 |
| ROC AUC | 0.9823 | 0.9413 |
| Average precision | 0.9899 | 0.9723 |
| TP / FN / FP / TN | 53,511 / 10,394 / 341 / 39,411 | 56,077 / 7,828 / 3,062 / 36,690 |

Per-family recall of v2 at threshold 0.5 (`models/cloudboot_meta.json`): UDP 99.97%, MSSQL 99.8%, LDAP 96.9%, NetBIOS 93.4%, Portmap 64.2%, UDP-lag 51.8%, SYN 34.9%. False positive rate on 430 held-out real benign flows from our own meter: 0 (small sample: this bounds the rate only to roughly 0.7% at 95% confidence).

**Class balance.** The test day is 62% attack. Accuracy and precision depend on that ratio; recall, specificity and AUC do not. We therefore lead with recall, false positive rate and AUC.

## 5. Where the model is weak (measured)
1. **Domain shift.** The benchmark is flood traffic from a lab. On a real server (labelled from its auth and web logs) v2 was close to blind to the traffic that actually attacks it: slow probes and password guessing, which are not floods and look like normal short connections. The benchmark does not show this; our own labelled recordings did (analysis of 2026-11-27).
2. **SYN floods** (35% recall): the masked TCP-flag features were the main cue.
3. **Per-flow scoring.** The model sees one flow at a time. Source-level behaviour (many small flows from one address) is handled outside the network by rules and corroboration (`corroborate.rs`, `logwatch.rs`), not learned.
4. **Fixed threshold.** One 0.5 cut-off for every node; a per-node adaptive threshold is on the backlog.
5. **Self-learning raises false positives.** The v7 snapshot gains recall (0.878 vs 0.837) but its false positive rate is 9x higher (7.7% vs 0.86%) and its AUC is lower. An earlier snapshot (v125, after much longer self-learning) flagged 44% of benign sources on our server. Two flaws in the guard that allowed this were fixed in agent 0.1.7 (section 6).
6. **Not measured:** robustness to evasion, performance under packet loss or sampling, calibration, confidence intervals across seeds (single run, seed 42).

## 6. Online learning on a node (`agent-rs/src/learn.rs`)
A node fine-tunes a **copy** of its model on attack flows (its own detections or a peer's report) and adopts the copy only if all of these hold on data the copy never trained on:
1. Recall on held-out attack flows rises (a quarter of the attack samples are held out; fewer than 8 attack flows, or fewer than 20 benign, is rejected as "not enough data").
2. Recall on an **anchor** set of other attack families does not drop by more than 2 points (guards catastrophic forgetting).
3. False positives on held-out benign flows do not rise by more than 2 points over both the model's first measured rate and the current model's rate on the same flows (so repeated small rises cannot compound).

Training: 40 epochs, learning rate 5e-4, batch 128, dropout 0.1, positives replicated to balance benign. A 6-hour cooldown between accepted updates; samples arriving during the cooldown are buffered (newest 2,000) and trained on in one batch.

Fixes made after analysing the v125 failure: recall was previously measured on training data when the sample was small (a fake "0% to 100%"); the benign pool could be tiny, which made the false-positive check blind. Now there is a minimum attack count, a true hold-out, and at least 300 reference benign flows in the pool.

Tests: a real attack family is learned; a poisoned report (benign flows labelled as attack) is rejected; too little data is rejected; the anchor is respected (`cargo test`, 65 unit tests pass).

## 7. Federated learning across nodes
There are two separate channels.

**A. Threat sharing (fast, samples).** A node that flags an attacker uploads a report to the platform artifact store: the source address, score, family, and up to 50 flow feature vectors (statistics, not packets or payloads). Only the report's SHA-256 and URL go on the Stellar ledger (Soroban contract `report`). A peer reads the ledger, downloads the report, checks the hash, and (a) blocks the source once enough independent reporters confirm, and (b) runs the section 6 fine-tune on the attached samples, treated as untrusted. A reporter whose samples cause a rejected update loses trust and is ignored after three strikes (`trust_ban`).

**B. Model rounds (FedAvg, weights).** The contract owns round numbers. Once per round each node uploads its current weights and submits `(round, sha256, uri, sample_count)` on-chain, signed with its Stellar key. An aggregator (`aggregator.py`, holds the contract admin key):
1. verifies each submitter's signature over `round:hash:uri`;
2. downloads the model only from the platform store and checks the hash and a 5 MB size cap (the CBM1 reader also rejects NaN, infinity and wrong length);
3. averages all 14,209 weights, weighted by `sample_count`, **capped at 1,000** per submitter because the count is self-declared;
4. uploads the result and commits it with the admin-only `set_current_model`, then opens the next round.
Nodes adopt the global model only if it is signed by the contract admin and its hash matches (`sync_global_model`).

Verified by: a 4-container test (one node reports, three peers learn from the chain and the enforcing ones block it in their kernel) and a PC-to-board federation test, all on Stellar testnet (`tests/live/rust_multi_device.py`, `STATUS.md`).

## 8. Federated-learning limitations (honest)
- **Trusted aggregator.** One service holds the admin key and decides what becomes the global model. This is centralised aggregation with on-chain auditability, not decentralised learning.
- **No Byzantine-robust aggregation.** FedAvg is a plain weighted mean; the only defences are the weight cap, signatures, and the local guard on each node. A coordinated group of poisoners could still bias the average. Median/trimmed-mean/Krum are not implemented.
- **No privacy mechanism on the weights or samples.** No secure aggregation and no differential privacy. Reports contain feature vectors of attack flows (no payloads, but not anonymised statistics either); tenants must opt in to sharing.
- **No pre-commit evaluation.** The aggregator does not test the merged model on held-out data before committing it.
- **Non-IID data.** Nodes see very different traffic; we have not measured how much averaging helps or hurts versus local-only learning (no ablation yet). The self-learning result in section 5 suggests local updates can drift.
- **Evidence is small-scale:** a handful of nodes and one contract on testnet, no fleet-scale test.
- **Known operational bug (2026-11-27):** global model sync on the VPS node failed because the model URI on the chain pointed to a different host than that node's backend; the pinning is deliberate, the aggregator must republish with the platform URL.

## 9. Security properties of the model path
Model and report files are fixed-layout floats or hash-checked JSON (no deserialisation of code). Every download is bound to an on-chain hash. Updates are signed (node key for submissions, platform key for config and commands, a separate release key for agent binaries). A node's wallet may only sign `report` and `submit_model_update` on our contract (backend signing policy).

## 10. Intended use
Per-server detection of volumetric and flow-level attacks with a human-approved or automatic block of the offending address, combined with log-based rules for slow attacks. Not a replacement for a WAF or a full IDS; not validated for encrypted-payload attacks, application-layer logic abuse, or IPv6 (IPv4 only today).

## 11. What we would do next
Per-source evaluation on our labelled recordings; a per-node threshold; a labelled-VPS-trained v3 (a candidate exists in `models/candidate_v3/`, not shipped: safer but catches few attackers at 0.5, better AUC); robust aggregation (trimmed mean) with an evaluation gate before commit; an ablation of local-only vs federated learning on held-out traffic.
