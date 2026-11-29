# cloudily.xyz (CloudBoot)

A peer-to-peer immune system for servers. Every server runs a CloudBoot node with its own ML model. When a node detects an attack it blocks the source, then publishes the attacker and its defense to a shared ledger on **Stellar**. Every other node reads the ledger, blocks the same attacker, **and learns from the attack data** so its own model gets better at that attack. The network behaves like one global firewall that keeps improving.

```
 attack ─► node A: detect ─► block ─► publish  hash + URI on Stellar, full attack samples off-chain
                                          │
            node B ◄── reads ledger ◄─────┤   verify sha256 → block source → fine-tune model
            node C ◄── reads ledger ◄─────┘   (guarded: rolled back if false positives rise)
```

## System architecture

Every node is outbound-only (no listening port, no inbound API). Nodes never talk to each other directly — threat-sharing fans out through the chain, not peer gossip. The backend is the only thing nodes and the dashboard call over HTTP; the chain is called directly by nodes, the backend, and the aggregator, each with its own key.

```
 Node A (agent-rs)              Node B (agent-rs)             Node N ...
  capture → flowmeter →
  detector (MLP) → local
  firewall block
      │(1) telemetry/report   │(2) pull signed config/cmd   │(3) pull signed release (update)
      ▼                       ▼                              ▼
 ┌──────────────────────────────────────────────────────────────┐
 │                    backend (FastAPI, central)                  │
 │  tenants, enroll tokens, node API keys, telemetry ingest,       │
 │  signing policy (signs report/submit_model_update per node),    │
 │  artifact store, release signer, chain mirror cache              │
 └──────────────────────────────────────────────────────────────┘
      ▲(4) dashboard reads only (HTTP; writes only via signed commands)
      │
   dashboard (Next.js, per-tenant fleet/threats/FL/audit view)

 Node A / B / N  ──(5) direct Stellar RPC, bypasses backend──►  Soroban contract (threatshare)
   report(indicator, severity, sha256(report), URL)               • threat log, dedup on repeat reporter
   submit_model_update(weights hash)                               • FL round state, one submission
   get_current_model / get_submissions                               per contributor per round
                                                                     • admin-only advance_round /
                                                                       set_current_model

 backend ──(6) periodic read-only chain mirror──► Soroban contract   (keeps the dashboard's "threats"
                                                                        view in sync without every
                                                                        page view hitting RPC)

 aggregator.py ──(7) reads get_submissions, verifies sigs, FedAvg──► calls set_current_model, advance_round
                                                                        (admin key; closes the FL round)
```

* **Customers run only the agent.** One command and one enrollment token from the dashboard; it starts in dry-run. `agent-rs/` is the production binary; `cloudboot/` is the Python reference/demo implementation kept in sync with it via golden-file parity tests.
* **The agent hosts nothing**: no port, no HTTP, no WebSocket. It calls our backend (telemetry, config, signed commands, report/model files, signing) and the Stellar RPC directly for chain reads/writes.
* **The chain is the shared ledger, not a peer network.** Reports and models are published as hash + URL; peers fetch the file from our store and verify the hash before trusting it. Each node has its own Privy-custodied Stellar wallet; the backend signs only `report` / `submit_model_update` calls for it — a real trust-minimization gap today, since the backend holds that signing capability for every node (tracked in `STATUS.md`).
* **Updates are the one place a node pulls trust material from the backend rather than the chain**: the backend signs a release artifact, the node's updater verifies the signature and version before swapping in a new binary/model, and a crash-detection path rolls it back.
* **The aggregator is a separate, out-of-band process**, not part of the backend or any node — it closes FL rounds on a timer (see `docker-compose` in `DEPLOYMENT.md`). It's a single point of failure for round advancement; there's no redundancy for it yet.
* **Data**: see the dashboard's Settings page and `REDESIGN_PLAN.md` section 7c. Cross-customer sharing and event history are opt-in.

Deploying the platform: [`DEPLOYMENT.md`](DEPLOYMENT.md). Plans and decisions: [`REDESIGN_PLAN.md`](REDESIGN_PLAN.md), [`AGENT_ROADMAP.md`](AGENT_ROADMAP.md), [`docs/`](docs/). Status: [`STATUS.md`](STATUS.md). Backlog: [`docs/BACKLOG.md`](docs/BACKLOG.md).

## Run it locally (whole platform on Stellar testnet)

Python 3.10+, Node 20+ (dashboard). Put your Privy app credentials in `.env` (optional; without them dev wallets are used) and deploy a testnet contract once: `python scripts/deploy_testnet.py`.

```bash
pip install -r requirements-dev.txt
python run.py demo          # backend + 3 agents of 2 customers + attack + aggregator round + a fresh node syncing; prints a timeline
python run.py backend       # just the backend on :9000 (dev login accepted)
cd dashboard && npm install && npm run dev      # http://localhost:3002 (dev login: any name)
python -m cloudboot.agent enroll --token <token from the dashboard> --backend http://localhost:9000
python -m cloudboot.agent run
```

**The production agent is the Rust binary** (`agent-rs/`, currently 0.1.10: one static file of about 4 MB, about 14 MB RAM; the Python agent above is the reference and demo implementation). Customers install it with the command the dashboard shows
(`curl -fsSL <your platform>/install.sh | sudo sh -s -- --token <token>`); `packaging/build_release.py` builds it for x86_64 and aarch64. See `AGENT_ROADMAP.md` for the plan and measured results.

Each node has a **mode** set in the dashboard: `off`, `approve` (blocks are proposals a human accepts) or `auto`. New nodes start in dry-run, and enforcement needs admin/root on that host. A kill switch and an allowlist are always available from the dashboard.

### Control plane and updates
* **Rules** (`agent-rs/src/rules.rs`, `logwatch.rs`, `scan.rs`, `corroborate.rs`): signed rule sets for SSH brute force, port scans and web abuse, rate-limit rules, per-rule switches and hit counts. A source flagged by both the model and a rule is corroborated. The dashboard Rules page lists rules per node, with history and filters.
* **Signed updates** (`backend/releases.py`, `agent-rs/src/updater.rs`): releases are signed with a release key, published to channels with staged rollout and a halt switch; nodes show "Update now" in the dashboard. Agents verify the signature before replacing themselves.
* **Learning guard**: fine-tuning needs 8+ attack flows so recall is measured on held-out flows, benign reference flows are always mixed in, and a cooldown (`LEARN_COOLDOWN_SEC`) batches updates.

## Peer CDN (second product, off the security path)
Publishers add one script tag and a `cdn-sw.js` file; their visitors' browsers then share static files with each other over WebRTC, every file hash-checked against a manifest signed by the backend, falling back to the origin on any failure. Pieces: `backend/cdn.py` (site registry, signed manifest indexer, hosted loader and worker, signalling rooms, stats), `backend/cdn_js/`, the dashboard `/cdn` page (script tag, nginx snippet per site, share of bytes served by peers), `cdn/` (original prototype), tests in `tests/test_cdn.py`. Not yet verified against a real nginx; domain ownership is not checked; consent notice needed before real use. See `docs/CDN_PLAN.md`.

## How an agent works (`cloudboot/`)

| Stage | Module | What happens |
|---|---|---|
| Sense | `sensor.py`, `flowmeter.py` | `capture`: live packets (scapy) aggregated into 45 flow features. `replay`: real CIC-DDoS2019 flows for demos. |
| Detect | `detector.py` | MLP over 45 flow features, plus a packet-count safety net for extreme floods. |
| Mitigate | `threatshare/defense.py` | Block via Windows firewall / nftables / iptables / pf. Every block has a TTL; the allowlist (private ranges, public resolvers, the host's own addresses) is never blocked. |
| Share (opt-in) | `agent.py`, `chain.py`, `soroban/` | After ≥2 flagged flows from one source: upload the report to our store, sign through the backend, publish `indicator, severity, defense, sha256(report), URL` to the contract. |
| Learn | `learn.py`, `agent.py` | Peers read the chain, fetch the report **only from the platform store**, verify its hash, block, and fine-tune with a guard (held-out attack samples, anchor families must not regress, benign false-positive rate capped against baseline). |
| Report | `agent.py` | Telemetry (counts and versions, no IPs), config and signed-command polling. |

A second peer reporting the same indicator counts as a confirmation; the contract dedups, so repeats cost nothing.

## The model (real numbers)

The shipped model is **v2** (`models/cloudboot.bin`, embedded in the Rust agent; reference weights `models/cloudboot.pt`). It is trained on CIC-DDoS2019 days 01-12 plus real benign flows recorded by our own flow meter, with 9 TCP-flag and packet-length features masked because live captures did not reproduce them exactly. It is tested on an **unseen day** (03-11). Reproduce with `python ai/train_v2.py`; the shipped metadata is `models/cloudboot_meta.json`.

| Metric (unseen day, 103,657 flows) | Value |
|---|---|
| Recall | 83.7% |
| False-positive rate | 0.86% |
| AUC | 0.982 |
| False positives on real benign flows | 0 of 430 |

Per family recall: UDP 99.97%, MSSQL 99.8%, LDAP 96.9%, NetBIOS 93.4%, UDPLag 51.8%, Portmap 64.2%, **Syn 34.9%**. WebDDoS has no data in this environment and remains an undemonstrated gap.

Weak spots, stated plainly: Syn and UDP-lag are what peer learning targets (offline, a node catching 14% of a SYN flood reached 94% after fine-tuning on 5 flows from a peer, benign false positives under 1%). The first live measurement of the older model (v1) on real traffic flagged 267 benign flows per 1,000; v2 (masked 9 TCP features, trained on real benign flows instead of dataset-only negatives) brought that to 0.0% measured live on the VPS after the signed update rollout. That's why **enforcement should stay off or in `approve` mode** until v3 is judged on a held-out day of VPS recordings (`ai/label_sources.py`, `ai/train_v3.py`, `docs/LABELLING.md`; a v3 candidate is in `models/candidate_v3/`, not shipped). WebDDoS recall has no data in this environment and remains an undemonstrated gap under every version shipped so far.

Features are only those a live flow meter can compute exactly (`ai/data_v2.py`). `cloudboot/flowmeter.py` has a self-check (`python -m cloudboot.flowmeter`).

### Watching the model live

Two dashboard panels track model health without a redeploy:

* **Model healing** (node page / Live page) — each local fine-tune (`agent-rs/src/learn.rs` / `cloudboot/learn.py`), before vs. after recall and false-positive rate, read straight from the node's own `model_update` events. Always live, no extra setup.
* **Model benchmark** (Learning page) — the full confusion matrix / metrics / ROC-PR-curve / per-family-recall report, read from `GET /v1/model-stats`. The backend never computes this itself (it has no labelled test set); it only serves whatever `python scripts/make_demo_report.py --publish-to <backend storage dir>` last published. Run that once data is available and the panel fills in within 60 seconds. The one-shot static version of the same report is `demo/model_report.html` (served at `/model_report.html` by the dashboard).

## Cost

Reads are free. A report is one Soroban transaction, well under a cent on Stellar (the dashboard shows fees spent). Cost controls: publish only after ≥2 flagged flows from a source (`PUBLISH_MIN_HITS`), one batched report per burst (`PUBLISH_DELAY_SEC`), one on-chain record per indicator, only a hash + URI on-chain, records expire (~30 days of ledgers) unless refreshed.

## Layout
`agent-rs/` Rust agent (production) · `cloudboot/` Python reference agent · `backend/` platform API (incl. CDN, releases, rules) · `packaging/` installer and release build · `cdn/` CDN prototype · `docs/` plans, research, backlog · `dashboard/` Next.js UI · `threatshare/` local firewall (legacy Python path, superseded by `agent-rs/src/defense.rs`) · `soroban/contracts/threatshare` Rust contract · `aggregator.py` FedAvg job · `models/` shipped model + metadata · `scripts/` testnet + VPS deploy helpers · `spikes/` Privy signing spike · `ai/` training scripts · `tests/` · `deploy/` Caddy + env template.

## Configuration
Agent: almost everything comes from the dashboard (policy, enforcement, sharing). Optional env overrides: `SENSOR` (capture|replay|off), `CAPTURE_IFACE`, `CLOUDBOOT_HOME` (default `~/.cloudboot`, `/data` in the container), `POLL_SEC`, `TELEMETRY_SEC`, `CONFIG_SEC`.
Backend and platform: `deploy/.env.example` (everything is documented there).

## Federated learning (operator setup)
Models are shared through the same contract; the contract admin is the only account that can commit a global model.
```
cd soroban && cargo build --release --target wasm32v1-none -p threatshare
python scripts/deploy_testnet.py        # uploads, creates, init()s the contract; writes CLOUDBOOT_CONTRACT and the admin key (AGGREGATOR_STELLAR_SECRET) to .env
# closes the current round (docker-compose runs this on a timer, see DEPLOYMENT.md):
AGGREGATOR_STELLAR_SECRET=... CLOUDBOOT_CONTRACT=... CLOUDILY_BACKEND=<public backend url> AGGREGATOR_TOKEN=... python aggregator.py
```
Agents submit one model per round (round numbers belong to the contract) to our artifact store and the chain; the aggregator FedAvgs the hash- and signature-verified submissions (weight = declared sample count, capped by `MAX_SAMPLE_WEIGHT`), uploads and commits the result, and opens the next round. Agents adopt a global model on startup only if it is signed by the contract admin and its bytes match the on-chain hash; model files are loaded with `weights_only=True`.

## Known limitations

- **Trust is still basic, but now has memory.** Policy is confirmations + severity + allowlist + TTL + the fine-tuning guard, plus a per-reporter trust score (`trust.json`) fed by that guard's own accept/reject verdict: a peer whose shared samples repeatedly raise false positives stops counting toward `MIN_CONFIRMATIONS` (`TRUST_BAN_THRESHOLD`). There's still no stake, and a reporter gets a few free strikes before being discounted, so a coordinated burst of first-time-bad peers can still land a false block.
- **Peer fetch trusts the URI on-chain, but link-local/multicast destinations (e.g. cloud metadata at `169.254.169.254`) are rejected by default**, not only when `PAYLOAD_HOSTS` is set. Other mitigations unchanged: http(s) only, no redirects, 1 MB cap, hash must match. `PAYLOAD_HOSTS` is still the right knob for restricting to known peer hosts in production — loopback/private addresses are allowed by default since nodes legitimately run on localhost or a private LAN.
- **Live capture's integration path (packets → `FlowMeter` → queue) now has a self-check** (`python -m cloudboot.sensor`), closing the "never run at all" gap. Real attacker traffic on a live NIC is still untested — that needs real hardware/deployment, not a local self-check — so distribution shift from the dataset-trained model remains a real risk.
- **Detection numbers above are dataset numbers**, not production numbers, and predate the v2 retrain. The one production signal measured so far is the benign false-positive rate (27.0% → 0.0% on the VPS after the v2 update) — encouraging, but a single-node, single-measurement result, not a validated production benchmark.
- **Testnet only.** Publishing takes ~7 s per report.
- **A failed publish now queues for retry** (`data/nodes/<name>/outbox.json`, retried every `PUBLISH_RETRY_SEC`, default 30s) instead of being dropped — survives node restarts. There's still no backoff/cap, so a sustained testnet outage just retries every interval indefinitely.
