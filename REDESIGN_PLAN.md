# Redesign plan: centralized SaaS dashboard, outbound-only client node

Status 2026-11-21: designed, then implemented for the demo/v1 (see STATUS.md for what is verified and what is not). Written 2026-11-21.

## 1. Goal and hard constraints

- **SaaS:** we host the dashboard, backend, aggregator and storage. Customers use a web dashboard that we run.
- **Customers host only the node.** A node is an agent on their server: sense, detect, block locally.
- **No API on the client node.** The node opens no listening port and serves no HTTP, WebSocket or health endpoint. It only makes outbound connections (to our backend, our storage, and Stellar RPC). A customer's firewall needs zero inbound rules.
- Local enforcement (firewall blocks) stays on the node; the customer's host is the only thing it touches.

## 2. Where the code differs today

| Today | Conflicts with |
|---|---|
| `cloudboot/node.py` is a FastAPI server: `/infer`, `/simulate/attack`, `/node/*`, `/agent/config`, `/ws/events`, `/health`, CORS `*` | no API on the client |
| Peers fetch reports and model weights from each node (`/reports/{digest}`, `/updates/{digest}`) | clients cannot host the files |
| Dashboard browser fetches node URLs directly (`NEXT_PUBLIC_NODES`, localhost defaults) | dashboard must read from our backend |
| No accounts, tenants, node enrollment, or fleet view | SaaS |
| Config and attack simulation call the node directly with a guessable fallback token | control must be pulled by the node |

What stays: the detector, flow meter, sensor, local defense, guarded fine-tuning, the Soroban `ThreatShare` contract (admin, rounds, hash-verified updates), and the aggregator.

## 3. Target architecture

```
 customer server                            our cloud
┌───────────────────┐   outbound HTTPS     ┌────────────────────────────────────┐
│ node agent        │ ───────────────────► │ ingest + control API (FastAPI)     │
│  sensor→detect    │  telemetry, events   │   auth: per-node API key           │
│  →block (local)   │ ◄─────────────────── │   tenants/users/nodes (Postgres)   │
│  fine-tune        │  config, commands    │   event store, fleet state         │
│  no listener      │   (node polls)       ├────────────────────────────────────┤
│                   │ ───────────────────► │ object storage (reports, models)   │
│                   │  signed upload URLs  │   served read-only to nodes        │
│                   │ ──┐                  ├────────────────────────────────────┤
└───────────────────┘   │ Stellar RPC      │ aggregator (cron): FedAvg, commit  │
        ▲               ▼ (outbound)       ├────────────────────────────────────┤
        │          ┌───────────┐           │ dashboard (Next.js) ──► backend    │
        └──────────│ Soroban   │◄──────────│ only; never talks to nodes         │
   reads threats   │ ThreatShare│  reads   └────────────────────────────────────┘
                   └───────────┘
```

Why this fits: the chain already carries only hashes and URIs. Moving the files from nodes to our object store keeps the integrity model (sha256 on chain) and removes the need for a node to serve anything.

### 3a. Two planes, and the chain stays (decided 2026-11-21)

The chain is kept as the shared threat ledger and the trust anchor. It is not replaced by a backend relay.

| Plane | Carries | Path |
|---|---|---|
| **Sharing plane** (trust) | threat reports, model updates, global model | node → our storage (file) + node → Stellar (hash + URI). Other nodes discover items **on the chain**, fetch the file from our storage, verify the sha256 against the chain. |
| **Fleet plane** (visibility/control) | status, events, blocks, model version, config, commands | node ⇄ backend (outbound HTTPS). The dashboard reads this plane only. |

- Detection data never flows node → aggregator. The aggregator only reads model submissions from the chain/storage, averages, and commits the global model.
- The backend mirrors chain state (threats, rounds, submissions) into Postgres by reading the chain, so the dashboard still reads only from the backend.
- Consequences: nodes keep their Stellar identity and pay their own fees (decision 1 below); no central party can silently rewrite the shared threat history; the backend is not on the trust path for blocking decisions.

## 4. Components

### 4.1 Node agent (client)
- Replace the FastAPI app with an asyncio agent: same detect, block, publish, learn logic, no HTTP server (`uvicorn` and the routes go away).
- Outbound only:
  1. **Telemetry push** to the backend: status, events, stats, model version, block list. Batched, retried, queued on disk when offline (reuse the outbox pattern).
  2. **Control pull**: poll the backend for config changes and commands (e.g. threshold, TTL, "run a test replay"). Commands are signed by the platform; the node verifies them against a pinned platform public key.
  3. **Artifact upload**: ask the backend for a signed upload URL, upload the threat report or model weights, then write hash + our URL to the chain.
  4. **Chain**: read threats, submit reports/model updates directly to Stellar RPC (outbound).
- Enrollment: `agent --enroll <token>` exchanges a one-time token for a long-lived API key, stored locally with the Stellar identity.
- Local-only inspection is a CLI (`agent status`, logs), not a network service.
- Demo/test hooks (`/infer`, `/simulate/attack`) become CLI/test-only code paths, not endpoints.

### 4.1a Install experience (requirement, 2026-11-21)
Customers must not need much manual configuration. Target: **one command and one secret**.
- Install: a single command (Linux first: installer script / package that sets up a systemd service; Docker image as the alternative) plus the **enrollment token** copied from the dashboard. Nothing else is asked.
- Everything else defaults or comes from the backend: wallet (Privy, created at enrollment), API key, contract address, RPC URL, platform public key for verifying commands, thresholds, TTLs, confirmations; these move out of env vars into config pulled from the backend with safe defaults.
- Auto-detect: capture interface, the server's own addresses and private ranges for the allowlist, OS firewall backend (nftables / iptables / netsh / pfctl).
- Safe by default: starts in **dry-run** (detect and report, no blocking). Enforcement is switched on from the dashboard (or one local flag) after the customer has seen what it would block.
- Self-update by pull from signed releases; no manual upgrades.
- Preflight check on first start (permissions for packet capture/firewall, reachability of our backend, Stellar RPC and storage) with plain-language fixes, reported in the dashboard.
- Uninstall removes service, rules it created, and local data; it also revokes the node.
- Success measure: a new node shows up online in the dashboard within about 5 minutes of install with no edited files.
- Stays configurable for experts through optional overrides; the defaults must be correct without them.

### 4.2 Backend (ours)
- FastAPI + Postgres. Tables: tenants, users, nodes (api key hash, status, last seen, version), events, model submissions/rounds mirror, config (per node/tenant), commands, audit log.
- Ingest endpoints (authenticated by node key): `POST /v1/telemetry`, `GET /v1/config`, `POST /v1/artifacts` (returns signed upload URL), `GET /v1/commands`, `POST /v1/commands/{id}/ack`.
- Dashboard endpoints (authenticated by user session, always tenant-scoped): fleet, node detail, events, blocks, threats, models/rounds, config edit, command issue.
- Rate limits and size caps on every ingest route.

### 4.3 Artifact storage
- Object storage (S3-compatible) holds reports and model files under content-addressed keys (`sha256`).
- Peers fetch reports/models from our domain only: `PAYLOAD_HOSTS` collapses to a single pinned host, which also closes the SSRF concern. The existing hash check against the chain stays; it means our storage cannot swap content undetected.
- Single point of availability: acceptable for a SaaS; chain still proves integrity.

### 4.4 Aggregator
- Already ours. Move from a manual script to a scheduled job (close round on a timer or when N submissions arrive); keeps the contract-admin key in our secret store; reads submissions from chain, downloads from our storage, FedAvg, commit, advance round.

### 4.5 Dashboard
- Talks only to the backend. Login, tenant switch, fleet overview (nodes online/offline, versions, blocks, attacks), node detail, threat feed, chain view, model/federated-learning view (round, submissions per node, global model hash and signature), config editor, command history, audit log.
- Remove `NEXT_PUBLIC_NODES`, the direct simulate buttons, and the hard-coded fallback config token. Simulation becomes a command queued to a node.

## 5. Security model

- Node to us: per-node API key (hashed at rest), TLS, key rotation and revocation from the dashboard.
- Us to node: only data the node requests by polling; commands signed with a platform key the node pins at enrollment.
- Tenant isolation: every row carries `tenant_id`, enforced in one query layer and covered by tests.
- Customer data: reports contain attacker IPs and flow features. Cross-tenant sharing is the product, so make it an explicit opt-in per tenant and document what is shared (no customer-side IPs or payloads).
- Existing protections to keep: allowlist, `MIN_CONFIRMATIONS=2`, TTL on blocks, guarded fine-tuning, admin-only global model, hash-verified downloads, `weights_only` loading.
- New risks to cover: stolen node key (revocation + anomaly alerts), compromised platform signing key (rotation plan), poisoned telemetry (validate, size-limit, never trusted for enforcement decisions).

## 6. Phases

0. **Decisions** (section 7) and a threat model review of the target design.
1. **Backend skeleton**: schema, node enrollment, API keys, ingest + config/commands endpoints, artifact upload URLs. Tests for tenant isolation and auth.
2. **Node agent**: strip the HTTP server, add telemetry push, control pull, artifact upload, offline queues, enrollment CLI. Keep detect/block/learn unchanged and covered by the existing tests. Add a test that asserts the process binds no listening socket.
3. **Move artifacts**: reports and models to object storage; point on-chain URIs there; pin the fetch host.
4. **Dashboard rewrite**: auth, fleet and node views, threat feed, FL view, config/commands; delete direct-to-node code.
5. **Aggregator job + rounds**: scheduled, monitored; redeploy the contract (admin set to the platform key).
6. **Hardening and launch**: load test with simulated nodes, key rotation drills, onboarding docs, Docker/packaged agent, billing hooks if in scope.

## 7. Open decisions

1. **Stellar fees and keys** (decided direction, chain stays): each node keeps its own key and submits outbound to Stellar RPC; we fund the account at enrollment and top it up from a platform wallet, with a per-node fee cap. Still open: cap values and top-up policy. (Backend-relayed writes were rejected: the chain must stay the independent ledger.)
2. **Auth provider** (decided 2026-11-21): **Privy** for dashboard login, and for creating and custodying the Stellar wallets (see 7b). Still ours to build on top of Privy: tenants, roles, invites (Privy has no organization model that I found); customer SSO is a Privy Enterprise add-on, so confirm it before promising SSO.
3. **Cloud and storage**: S3-compatible provider choice; region and retention for reports.
4. **Cross-tenant sharing policy**: opt-in default, what fields are shared, how a customer can withdraw.
5. **Billing**: per node, per round, or flat; whether it ships in the first release.
6. **Mainnet timing**: the contract is testnet-only today.
7. **Offline behavior**: how long a node keeps enforcing and queueing when it cannot reach us (recommended: indefinitely for enforcement, bounded disk queue for telemetry).

## 7a. Demo decisions (made 2026-11-21)

- **Stellar testnet, self-funded nodes.** Each node creates its own key and is funded by friendbot, so the demo needs no wallet setup and costs nothing. Fees are paid by the node that sends the write (see decision 1 for production).
- **Contract:** one freshly deployed `ThreatShare`, `init` with the aggregator key as admin; the demo sets `CLOUDBOOT_CONTRACT`.
- **Flow (`python run.py demo`):** 3 nodes start, a replayed attack hits node a, a publishes to the chain, b and c read it, block the source and fine-tune; then the admin runs `aggregator.py`, which commits a global model for the round; the demo shows a fresh node syncing it.
- **Shown:** detection, local block (dry-run), on-chain publish with fee, peer learning with the guard, round close and global model sync.
- **Not shown:** the SaaS layers (backend, tenants, outbound-only agent). They are post-demo work; the demo uses today's node.

## 7b. Privy wallets for nodes (decided 2026-11-21)

Reason: we need wallets to fund and sign, and Privy creates them, so nothing has to generate or hold a key on the customer's server.

- Privy creates one Stellar wallet per node at enrollment (Tier 2 chain, ed25519, signing through Privy's raw-sign API). We fund it, and it pays the node's fees.
- The Privy app secret must live only in our backend; it can never be on a client node. So the node does **not** sign locally any more: it asks our backend to sign. Flow: node builds the Soroban transaction (outbound to Stellar RPC for account/simulation) → sends the payload hash to the backend over its authenticated channel → backend calls Privy raw-sign → returns the signature → node submits to Stellar RPC itself.
- Changes in the code: `Chain` (`cloudboot/chain.py`) signs with a local `Keypair` today; it needs a pluggable signer. Model-update and command signatures (`round:hash:uri`) go through the same signer. The node verifies other parties with public keys exactly as before.

**Settled for now (2026-11-21), signing power (consequence 1):** we accept that our backend signs on behalf of nodes for the demo and v1, with these controls required from day one: (a) Privy policy per node wallet allowing only the `ThreatShare` contract's `report` and `submit_model_update` calls; (b) rate limit per node; (c) append-only audit log of every sign request (node, payload hash, time); (d) the contract admin key lives in a separate Privy wallet with a stricter policy and no node-triggered signing. Revisit before mainnet: the options then are node-held keys with Privy only for funding, or multi-party approval. The ledger still protects integrity (hashes, admin-only global model); it no longer protects against a compromised backend, and we say so in customer-facing security docs.

**Consequences to accept or resolve:**
1. The backend can now sign as any node. That weakens "no central party controls the ledger" (§3a): a compromised backend or Privy app could publish reports and model updates in any node's name. Mitigations to design: per-node signing policy in Privy (only the contract's allowed methods, rate limits), audit log of every sign request, and the contract's admin key kept in a separate Privy wallet with stricter policy.
2. Sign requests add a backend round trip and a per-signature cost per node action. Needs a budget with the fee caps in decision 1.
3. Availability: a node that cannot reach the backend cannot publish to the chain. Local blocking is unaffected, and publishes queue in the outbox.
4. **Signing spike** (`spikes/privy_soroban_spike.py`, status 2026-11-21): the node's wallet is the transaction's source account and the reporter, so Soroban simulation should return SOURCE_ACCOUNT credentials and only the transaction-envelope signature is needed, which is one ed25519 signature over `tx.hash()`. Privy `POST /v1/wallets/{id}/raw_sign` with `{"params": {"hash": "0x<32 bytes>"}}` returns `data.signature` (0x hex); its Stellar example verifies the signature over the raw hash with no extra hashing. **Verified offline:** attaching an externally made signature to a Soroban envelope matches the SDK's own signing (`python spikes/privy_soroban_spike.py`). **Verified on testnet 2026-11-21: PASS.** Privy created a Stellar wallet with a `G...` address, simulation returned `SOROBAN_CREDENTIALS_SOURCE_ACCOUNT` for `report()`, Privy's raw_sign signature over `tx.hash()` was accepted, and the report landed on-chain. No `privy-authorization-signature` was needed for this app's server wallets. Decision 7b stands. Remaining caveat: Privy rate limits, per-signature cost and wallet policy enforcement are not yet tested. Re-run: `python spikes/privy_soroban_spike.py --testnet`.

## 7c. What we share and store (verified against the code 2026-11-21; defaults chosen 2026-11-21)

### Today (node code)
- **Shared:** on-chain threat record (attacker IP, type, severity, defense, report sha256, report URL, reporter addresses, first-seen); report file (attacker IP, node name, family, score, timestamp, up to 30 flows x 45 numeric flow features); model weights (58 KB).
- **Stored on the node** (`data/nodes/<name>/`): `identity.json` (Stellar secret, plaintext), `reports/`, `updates/`, `model.pt`, `trust.json`, `outbox.json`, `mitigations.log` (blocked IP, type, score).
- **Memory only:** last 30 flows for each of the last 2000 source IPs, 1500 benign flows (fine-tune guard), last 500 events, block list.
- **Never collected or shared:** packet payloads, destination IPs/ports/protocol, the customer's own traffic, firewall rules. `/network/*` returns counts only.
- **Privacy points:** a false positive publishes a legitimate client's IP and flow numbers (on-chain part is public and permanent); shared weights are partly trained on the customer's benign flows (low leakage risk, not zero).

### Target (our side), defaults
| Store | Holds | Retention default |
|---|---|---|
| Object storage | threat reports; node model submissions; global models | reports 30 days (= contract TTL); submissions deleted a few rounds after the round closes; current global model + short history |
| Postgres | tenants, users, nodes, API-key hashes, status/last-seen **timestamp only**, config, commands | while the account exists |
| Postgres | fleet status: counts, versions, model version, fees; **no IPs** | 90 days of history |
| Postgres | mirror of chain threats, rounds, submissions | follows the chain/contract TTL |
| Postgres | audit log: sign requests (node, payload hash, time), commands | 1 year, append-only |
| Postgres (optional) | event history with attacker IPs | **off by default**; tenant setting, 7 days when on |
| Secrets store | Privy app secret, platform signing key | rotated; no node wallet keys held by us |

### Rules that follow
1. The address-to-tenant mapping is confidential and never exposed in shared views: joined with the public chain it reveals which customer was attacked by whom.
2. Do not store the node allowlist contents (it can hold the customer's internal ranges), or store them encrypted and tenant-scoped.
3. Do not store a node's public IP: keep a last-seen timestamp only; access logs are short-lived.
4. Tenant isolation is enforced in one query layer and tested; counts alone are commercially sensitive.
5. Cross-customer sharing of reports is opt-in per tenant (decision 4), with a way to withdraw and a documented false-positive handling path (we cannot delete from the chain, so report content must stay off-chain).
6. Node-side hardening to schedule: encrypt or move `identity.json` (moot once Privy holds wallets), cap `reports/` retention, set `MITIGATIONS_PATH` to a managed location.

## 7d. Implementation status (2026-11-21)
Phases 1-5 are built: backend (`backend/`), outbound-only agent (`cloudboot/agent.py`, no web framework imported, tested), artifacts in our store, dashboard rewrite, scheduled aggregator, deployment packaging. Defaults taken for open decisions: SQLAlchemy + Postgres (SQLite in dev/tests); artifact store = backend-managed volume behind content-addressed URLs (S3 swap later); Privy for login and wallets; chain stays; sharing and event history opt-in; fees paid by node wallets funded at enrollment (friendbot on testnet). Still open: fee caps/top-up on mainnet, billing, storage provider (S3), mainnet timing, offline policy beyond "keep enforcing and queue", legal. Phase 6 (hardening/launch) is not done: see STATUS.md "Not verified".

## 8. Out of scope for this redesign

Detector retraining (Syn 13.5%, UDP-lag 27.7%, WebDDoS 0% recall), per-source/time-window scoring, and the trademark are tracked separately in `STATUS.md`.
