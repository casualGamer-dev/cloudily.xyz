# Onboarding: cloudily.xyz

## What This System Does

This is a distributed intrusion-detection and DDoS-mitigation product. A small
agent runs on each customer's machine, watches network traffic, scores it with
a machine-learning model, and blocks addresses it flags as malicious using the
local firewall. When one customer's node sees an attack, it publishes a hash
of that threat to a shared ledger (a Stellar blockchain contract) so other
customers' nodes can verify and block the same attacker without having to see
the traffic themselves. A central backend handles enrollment, config, and
model updates; a web dashboard lets customers see their fleet and threat
activity.

## Architecture at a Glance

The system has two parallel implementations of the same agent, plus a
backend, a chain layer, and a dashboard:

- **`agent-rs/`** — the production agent (Rust). Single static binary,
  outbound-only (opens no listening port). This is what customers actually
  run.
- **`cloudboot/`** — a Python reference implementation of the same agent,
  used for the demo flow (`run.py demo`) and as a cross-check against the
  Rust port (golden-file parity tests prove they behave identically).
- **`backend/`** (FastAPI) — the only thing agents and the dashboard talk to.
  Handles tenants, enrollment, telemetry ingest, signed config/commands, and
  Stellar key custody.
- **`soroban/contracts/threatshare`** — the on-chain contract. Agents and the
  backend read/write it over Stellar RPC, not via code import; it's the
  shared, tamper-evident log of threats and federated-learning rounds.
- **`dashboard/`** (Next.js) — reads only from the backend's HTTP API.
- **`ai/`** — offline training and golden-fixture generation. Tooling, not
  runtime code; it depends on `cloudboot/`, not the other way around (with one
  exception noted in Gotchas).

The spine — the handful of things everything else depends on, directly or
indirectly:

1. **`agent-rs/src/agent.rs`** (and its Python twin, `cloudboot/agent.py`) —
   the orchestrator. Owns the whole loop: sensor → detector → firewall →
   backend report → chain publish → federated learn. Everything else in the
   agent is a dependency of this one file.
2. **`agent-rs/src/flowmeter.rs`** (`cloudboot/flowmeter.py`) — defines the
   45-feature flow representation. The model, the training pipeline, and the
   golden tests all depend on this shape staying consistent.
3. **`agent-rs/src/detector.rs`** + **`models/cloudboot_meta.json`** — the
   scoring contract (feature list, threshold) shared across Rust, Python, and
   the training scripts in `ai/`.
4. **`backend/app.py`** — the single API surface every node and the
   dashboard talk to. Its `STATUS_KEYS` set and route shapes are a contract
   every other part of the system depends on.
5. **`soroban/contracts/threatshare/src`** — the on-chain schema that
   `chain.rs`/`chain.py`/`aggregator.py` all encode against.

## Where to Start Reading

Read in this order:

1. **`STATUS.md`** (repo root) — not code, but read it first anyway. It's the
   live, honest source of truth for what's built, what's verified, and what's
   known-broken. Written more recently and more reliably than the other
   planning docs at the root.
2. **`cloudboot/agent.py`** — read this before `agent-rs/src/agent.rs`. It's
   ~630 lines vs. 1300+, has the same structure, and is easier to hold in your
   head as you learn the agent's loop (detect → block → report → publish →
   learn).
3. **`agent-rs/src/agent.rs`** — the production version of the same loop.
   Once you understand the Python one, map it onto this.
4. **`agent-rs/src/flowmeter.rs`** — the feature representation every other
   piece of the ML path depends on. Small, self-contained, worth understanding
   in isolation before you look at the model or detector.
5. **`backend/app.py`** — the API contract. Read this once you understand
   what an agent is reporting and asking for, so the endpoints make sense in
   context rather than as abstract routes.

## Known Fragile Areas

- **`agent-rs/src/agent.rs`** — the riskiest file in the repo. It's the
  spine, it's 1300+ lines, and it has **no inline unit tests and no
  integration test that constructs an `Agent` or calls `.run()`**. It grew by
  bolting on whole subsystems commit-by-commit (updater, control plane, L7
  detection, chain sync) with no refactor pass in between. Treat any change
  here as higher-risk than the line count alone suggests, and write a test
  before you touch it if one doesn't already cover your change.
- **The detector is not safe to enforce with, right now.** First live
  measurement flagged 267 benign flows per 1,000 in production, against 0.37
  per 1,000 in lab testing — it's flagging ordinary traffic. This is a known,
  open problem (see STATUS.md), not a regression you're about to cause,
  but do not assume the current threshold/model is trustworthy for blocking
  decisions.
- **`backend/app.py` ⇄ `backend/releases.py` / `backend/rules.py`** — a real
  circular import. `app.py` imports `releases`/`rules` at the *bottom* of the
  file, after the symbols those modules need from it are defined. It works,
  but it's load-order-fragile: reordering code near the top of `app.py` can
  break the import at startup in a way that's confusing to debug.
- **`agent-rs/src/defense.rs`** (764 lines, directly executes firewall
  blocks/unblocks on real traffic) has no parity test against its Python
  counterpart `threatshare/defense.py`. If the two drift apart in behavior,
  nothing will catch it until it shows up live.
- **`threatshare/defense.py`** looks like a leftover from before the Rust
  port — duplicate firewall/mitigation logic that may no longer be the one
  actually used in production. Confirm which path is live before assuming
  changes here have any effect.

## Historical Context Worth Knowing

- **This isn't the first architecture.** Git history shows deleted
  directories from earlier iterations — `server/app/*`, `agent/agent.py`,
  `agent/index.js`, `cloudboot/node.py` — that no longer exist in the current
  tree. The project has been restructured at least twice (an earlier
  Node-based agent, then a Python one, now the current Rust/Python pair).
  `threatshare/defense.py` is a likely survivor of one of those transitions.
- **The two agent implementations are intentional, not redundant.**
  `cloudboot/` (Python) isn't dead code sitting next to `agent-rs/` (Rust) —
  it's kept deliberately in sync as a reference implementation, verified by
  golden-file parity tests and used for the demo/testnet flow. Don't assume
  you can delete one without checking what depends on the comparison.
- **No commit in this repo's history has ever been reverted.** There's no
  pattern of "fix, then undo, then refix" to watch out for — the churn here
  is from feature accretion, not firefighting. Read commit messages at face
  value; they're not hiding a flip-flopped decision.
- **The blockchain layer is a shared log, not a consensus mechanism.**
  Soroban/Stellar here is used so independent tenants' nodes can verify a
  threat report without trusting each other or a central server — it's not
  doing anything cleverness-related with consensus. Don't over-think its role
  when reading `chain.rs`/`chain.py`.

## Common Gotchas

- `cloudboot/flowmeter.py` and `cloudboot/sensor.py` both import from
  `ai/data_v2.py` inside their `__main__` self-test blocks — meaning a core
  runtime module technically depends on a training-tooling module. It's only
  exercised when running the file directly as a script, not in the actual
  agent path, but it's a real layering inversion and will look wrong the
  first time you trace it.
- `agent-rs/` is a standalone binary with **no inbound code dependents** —
  nothing imports it as a library. Its coupling to the rest of the system is
  entirely at the protocol/artifact level: the backend verifies signatures it
  produces, `packaging/` scripts invoke its CLI, and `models/*` files have to
  match the format its `detector.rs`/`model.rs` expect. Don't go looking for
  Rust `use` statements elsewhere in the repo pointing at it — there aren't
  any.
- Three overlapping planning docs exist at the repo root
  (`AGENT_ROADMAP.md`, `REDESIGN_PLAN.md`, `STATUS.md`). `STATUS.md` is the
  one to trust for current state; the other two are historical/aspirational
  and can disagree with what's actually true today.
- Changing `backend/app.py`'s HTTP contract (routes, `STATUS_KEYS`, response
  shapes) has a much larger blast radius than changing its Python-level
  function signatures — almost everything that depends on the backend talks
  to it over HTTP, not via import, so grep for route strings and field names,
  not `from backend import`.
