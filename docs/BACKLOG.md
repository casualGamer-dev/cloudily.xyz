# Backlog (written down 2026-11-24, to do later)

## Before a hackathon demo
1. **Testnet rehearsal.** Full flow on Stellar testnet with two nodes: attack, report published, fee paid, peer confirmation, block on the second node. Not shown since the VPS rollout (the VPS node is in `off` mode, so it shows 0 published, 0 fees).
2. **Real flood test.** Traffic generator (`agent-rs/examples/loadgen.rs`) against a test node: show the model and rules stopping it. Not run since model v2 shipped.
3. **Second node.** A Docker node if the Uno Q stays disconnected; the Uno Q is on 0.1.0 and needs Update now when reconnected.

## Model
- **v3:** after about 3 days of VPS recordings including a weekend: `python ai/label_sources.py`, review `data/labels/summary.txt`, then `python ai/train_v3.py --labels data/labels/labels.parquet --holdout-day <date> --model-version 3`, judge on the held-out day, staged rollout. See `docs/LABELLING.md`.
- Per-node adaptive threshold; v4 inputs and an XGBoost comparison only if v3 falls short.
- Catch rate of the rules on labelled attackers is 32% (`tests/replay_check.py`): single probes are invisible to rate rules.

## Kernel fast path (eBPF/XDP), later
- Move the blocklist drop, per-source counters (packets, SYNs, new flows) and rate limits into the kernel with an XDP program (Rust, `aya` crate). Userspace keeps the model, rules, corroboration, approval and telemetry. Enforcement today is already in the kernel (nftables/iptables); this would only make the hot path cheaper under a flood.
- Do after the real flood test (it shows whether the current path is the bottleneck) and the repo research (gatekeeper, tempesta). Needs a kernel with `CAP_BPF`; cloud VMs often only allow slower generic XDP mode, so measure on the VPS first.
- Must be fail-safe: allowlist and SSH enforced inside the program, automatic detach when the agent dies or the kill switch is pressed, staged rollout through the existing off/approve/auto gate.
- On the VPS, web traffic comes through the Cloudflare tunnel, so it mostly helps direct traffic (SSH, internet-facing nodes).

## From the repo research (2026-11-24, details in RESEARCH_GATEKEEPER_TEMPESTA.md)
- Block escalation for repeat offenders; response-code block rule; real client address behind the tunnel (test); bogon source filter; scanner user-agent list comparison; default `ratelimit match=syn` suggestion. Scheduled as track C in `HACKATHON_TIMELINE.md`.
- Slow-connection and incomplete-handshake detection (investigate first, needs per-connection data); challenge pages with random delay and signed cookie (with the nginx and CDN role); trust tiers; mesh sharing of block notices between one tenant's nodes; fingerprints where we terminate TLS.

## Small things
- Click **Update now to 0.1.6** on `vps-collector`, then check the per-rule switches on its node page.
- Check the newest recorder file: `dir` should be `out` for the machine's own addresses.
- Corroboration (model + rule on one source) has unit tests but no live end-to-end test.
- A rule that fired while switched off stays quiet about that source for 10 minutes after it is switched on again.

## User side
- Back up `release-key.pem`; move `vps details.md` out of the project; consider rotating the host tunnel token that was printed in an early recon.
- MariaDB listens on the public port 3306 on the VPS: bind it to `127.0.0.1` or block it.

## Deferred (decided earlier)
- Batched reporting with a fee cap, a fleet-scale load test, Privy wallet authorization key, mainnet review, TLS crypto swap, MFA, multi-tenant membership, email delivery of invites.

## UI overhaul (2026-11-24)
- Night chart design system shipped on every dashboard page (see DESIGN.md, PRODUCT.md, .impeccable/surfaces/dashboard.md). Not yet done: a detail pass on the node page Actions/Events cards.
