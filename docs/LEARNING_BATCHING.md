# Learning cooldown and batching

## Problem
Every own detection and every peer report started a fine-tune in `agent-rs/src/agent.rs` (`learn()`), and every accepted one bumped `detector.version`.
A burst of attacks produced several model versions within minutes. The guards (8+ attack flows, false-positive and recall checks) only decide
whether one update is accepted; nothing limited how often updates happen.

## Done (agent 0.1.8)
- `learn.rs`: `COOLDOWN_SECS = 6 * 3600`; the guard now also rejects an update whose false positives rise more than `MAX_FPR_RISE` over the current
  model's rate on the same held-out flows (the old check only compared with the node's first baseline, measured on a different pool; a real update
  went 2.2% -> 4.9% and was accepted).
- `agent.rs`:
  - `learn()`: inside the cooldown (`model.bin` mtime, survives restarts) samples go to `learn_buf` (newest `BATCH_MAX = 2000`), saved to `learn_buf.json`
    and reloaded at startup. After the cooldown the next call trains once on the buffer plus its own samples, with `reporter = None`.
  - Timer: the `reaper` loop calls `flush_batch()`: when the cooldown is over and at least `MIN_ATTACKS` samples wait, it trains on them without waiting for a detection.
- 60 agent tests pass. No test for the batching itself.

## Remaining downsides
- Slow adaptation (up to 6 hours), buffered samples can be stale, one version bump can stand for many detections.
- A rejected or "no improvement" batch is discarded; there is no retry.
- A big attack can fill the 2000 cap and push out older, quieter samples (no per-source cap).
- Peer trust: a mixed batch credits nobody, so a poisoner is never penalised. Moot while there are no peers.

## Not built (build when peers exist)
1. Per-source cap in the buffer.
2. Reporter per buffered sample: store `(Features, Option<reporter>)`; credit each reporter on accept; on reject re-run the guard per reporter to find who is bad.

## Open
- 6 hours is a guess; tune it against real traffic.
- Decide whether to commit and cut release 0.1.8.

## 0.1.9 fixes (found on the VPS, 2026-11-27)
- Telemetry stuck for 8 hours: the agent queued up to 200 events but the backend takes 100 per request (422); the requeue pushed the queue past the
  `== 200` trim check so it grew unbounded until the body passed 6 MB (413). Now: trim with `>=`, send at most 100 per call, drop a batch the backend
  refuses (4xx except 408/429).
- Chain subscriber failed every poll since Nov 25 ("simulation read more than 400 ledger entries"): reads were 50 records (200 for pending). Now the
  page halves when a read is over the limit and stays smaller.
- Not code: the VPS's own public address (152.67.7.144, NAT'd, not on the interface) is flagged as an attacker; add it to the dashboard allowlist.
- Not code: global model sync fails ("uri is not on the platform artifact store"): the model URI on the chain is on another host than this node's backend.
  The pinning is deliberate; the aggregator must republish the model with the platform URL.
