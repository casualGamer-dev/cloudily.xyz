# Next features, in phases (written 2026-11-24)

Order is by value and by what each phase needs from the one before. Every phase ends with tests, a live check, and a line in `STATUS.md`. Nothing here opens a port on a customer's server: all notification and data flow stays outbound from the platform or the agent.

## Phase A: Alerts (highest value)
Why: approve mode only works if the owner hears about proposals. Today nobody is told when something needs approval or a node goes offline.

- Channels: a generic signed webhook first, then Discord and Slack as webhook formats; email later.
- Events: proposal waiting for approval, node offline (no heartbeat for N minutes) and back online, attack spike (detections per hour well above that node's median), kill switch pressed or released, update rolled back.
- Settings: one place in Settings to add a channel, pick which events go where, send a test message, and set quiet hours; per-channel on/off.
- Backend: a small `alerts.py` with an event queue, a worker with retries and a per-event rate limit (no storm of messages in a flood), delivery log visible in the Audit log. Webhook URLs are stored encrypted-at-rest or as secrets, never shown again after saving.
- Safety: payloads carry counts and node names, never attacker addresses unless the tenant already stores events; webhook URLs must be https and not point at private ranges (SSRF guard).
- Done when: a test proposal in approve mode produces one Discord message within 30 seconds, a stopped agent produces one "offline" message and one "back online", and a flood of 500 detections produces at most one spike message.

## Phase B: Understanding a block
Why: trust. The owner should see why something was blocked and what we know about an address.

- B1. Explain this block: every rule row gets a plain-language reason built from its evidence ("5 failed SSH logins in 10 minutes, and the model scored it 0.97"), using the corroboration text the agent already sends.
- B2. Attacker detail page (`/threats/[address]`): which nodes and rules saw it, when, model score, peer reports from the ledger, current rule state, one-click block or allowlist. Needs a read endpoint that joins rules, events (when stored) and ledger threats.
- B3. Allowlist suggestions: when a flagged address later logs in successfully over SSH (the agent already tracks "Accepted"), the agent reports an "accepted login from a flagged source" event and the dashboard offers one-click allowlisting with the evidence shown.
- Done when: clicking an address from Threats, Rules or the node event list opens its page; a flagged-then-logged-in address shows a suggestion banner; every pending rule row shows its reason sentence.

## Phase C: Live feel and fleet control
- C1. Live feed on the node page: new detections slide in at the top as they arrive (server-sent events or a 2 second poll of events since the last id), with the profile's newest mark settling in. Quiet when idle.
- C2. Fleet-wide switches: "apply to all nodes" for per-rule on/off, thresholds, mode and update policy, with a preview of which nodes change and an audit entry per node. Matters once there is more than one node.
- Done when: a replayed test attack appears on the open node page within 3 seconds without a refresh, and a fleet-wide rule toggle changes every node's config in one action.

## Phase D: Reports and public view
- D1. Weekly report: counts caught and blocked per node, top rules, top attacker networks, anything awaiting approval, model and agent versions; delivered through the Phase A channels (and viewable in the dashboard).
- D2. Public read-only live threat view for the shared ledger (no customer data: indicators, severity, number of reporters, first seen), built from data the Threats page already loads. A strong visual for a demo.
- Done when: the report arrives on schedule with numbers matching the dashboard, and the public page shows the ledger without any login or tenant data.

## Already in the backlog (unchanged, see BACKLOG.md)
Testnet rehearsal with two nodes, a real flood test, a demo script with a fallback recording, model v3 after about 3 days of data, MariaDB public port, `release-key.pem` backup, node page Actions and Events polish.

## Phase E: Chat assistant (provider: NVIDIA NIM, model and key to come from the owner)
- Panel in the dashboard; the backend calls the NIM OpenAI-compatible chat endpoint (base URL, model and key in backend config, key only as a secret, never committed).
- Read-only first: summaries of a node, the fleet, pending proposals, recent threats and the audit log, from tools that wrap existing API endpoints and run with the signed-in user's tenant scope. Fallback if the model calls tools badly: the backend builds a fixed summary and puts it in the prompt.
- Actions later, only as proposals the user confirms with a button (the existing approve flow); the chat never executes directly.
- Safety: tool results are data, not instructions; attacker-controlled strings (user agents, paths, log lines) are quoted and length-capped; per-tenant daily cap; opt-in per tenant with a plain statement of what is sent (counts and rule names by default, not raw addresses); every chat action goes in the audit log.
- Done when: "what happened on <node> last night?" answers from real data and matches the dashboard; a test with injected text in an event does not change behaviour; one tenant cannot read another's data through the chat.
- Estimate: read-only about 3 to 4 hours once the key and model are available (most of it testing), confirmable actions about 2 more hours.

## Later idea: opt-in CDN role
Separate optional role for nodes, with script injection through an nginx snippet first (Apache and others later). Not started, not needed for the hackathon. See `CDN_PLAN.md`.

## Suggested order
A (alerts) first, then the testnet rehearsal and demo script from the backlog, then B1 and B2, then C1, then B3, C2 and D.
