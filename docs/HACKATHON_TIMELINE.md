# Hackathon timeline (rewritten 2026-11-24, demo on 2026-11-28)

Rules: (1) the demo must work end to end, (2) the CDN slice, (3) small wins from the research, (4) extras only if time is left. Everything is grouped into tracks that touch different parts of the repo, so they can run at the same time. Background: `CDN_PLAN.md`, `RESEARCH_FINDINGS.md`, `RESEARCH_GATEKEEPER_TEMPESTA.md`, `BACKLOG.md`.

## Tracks (can run in parallel)
Each track owns its own files, so they do not collide. Only the backend track needs care, because three items edit `backend/app.py`; do those one after another.

| Track | Owns | Work | Needs from others |
|---|---|---|---|
| **A. Proof** | `tests/live/`, Docker, `scripts/` | Second node in Docker; testnet rehearsal with two nodes; real flood test; fallback recording | A second node is also used by track B |
| **B. CDN slice** | `backend/` (new `cdn.py`), new node role binary, new `dashboard/app/cdn/`, loader script | Signed manifest; node CDN process; loader; dashboard CDN page; draining | Second node from A; telemetry already exists |
| **C. Agent small wins** | `agent-rs/` only | Items from the research that change the agent (list below); one staged release | Release is a user click; must reach the VPS by Thu night |
| **D. Dashboard demo extras** | `dashboard/` (existing pages), backend rule metadata | ATT&CK technique names on rules; GeoIP map of attackers; plain-language "why blocked" text | Reads data the backend already stores |
| **E. You (user)** | VPS, GitHub, keys | MariaDB port 3306; back up `release-key.pem`; release and update clicks; Discord webhook URL if we do alerts | Nothing blocks on E except track C's release |
| **F. Pitch** | `docs/` | Demo script, slide on what is built versus next, wording | Needs results from A and B |

**Done 2026-11-24, not yet deployed:** wallet balance on the node page and Fleet (backend `GET /v1/wallets`, cached about a minute), low or not-funded warning, and a testnet-only "Top up" button (`POST /v1/nodes/{id}/wallet/fund`, one try a minute, audited). Backend tests pass; the dashboard builds but has not been looked at in a browser yet.

## Day by day
| Day | A. Proof | B. CDN | C. Agent | D. Dashboard | E. You | F. Pitch |
|---|---|---|---|---|---|---|
| Tue 24 | Docker second node up; testnet rehearsal starts | Manifest signing and healthy-node list in backend | Check block durations, response-code and real-client-address handling in the rules (reading, tests only) | ATT&CK names for rules | MariaDB port; key backup | Outline demo script |
| Wed 25 | Finish rehearsal; flood test | Node CDN process (cache, hash check, caps, kill switch) | Implement the small wins; unit tests; replay check | GeoIP map | Be ready for the release click | Update script with real numbers |
| Thu 26 | Rehearse CDN on two nodes | Loader script; dashboard CDN page; draining | Release 0.1.7 staged; confirm on the VPS node by night | "Why blocked" text | Release click and update click | Slide; fallback script |
| Fri 27 | Full run on the public site; record fallback video | Fix what the rehearsal breaks | Only fixes, no new release unless broken | Visual check in both palettes on phone | Smoke test on your phone | Final script |
| Sat 28 | Smoke test only | | | | | Demo |

**Freeze rule.** No new agent release after Thu night, and no new features after Fri evening. If a day slips, drop work from the bottom of its own track; do not borrow time from track A.

## Track C: what the research gives the agent (small, testable)
Do in this order, each with a unit test and a replay check (`tests/replay_check.py`):
1. Check how long our blocks last; if fixed, add escalation: short first block, longer for repeat offenders (from gatekeeper's decisions with lifetimes).
2. Block on error responses: many 404/403/401 from one source in a short time (from tempesta `http_resp_code_block`); first check whether `scanner` and `probing` already do this.
3. Confirm the web rules key on the real client address behind the Cloudflare tunnel, with a test (tempesta tracks `X-Forwarded-For`).
4. Bogon source filter: ignore or drop private and reserved source addresses on a public interface.
5. Compare our scanner user-agent list against tempesta's list of tool names; add missing names in our own wording (do not copy the file).
6. Suggest `ratelimit match=syn` as a default rule (separate budget for risky packet types, from gatekeeper).

## Extras (only if time is left, in this order)
1. **Alerts, first slice of Phase A:** a Discord or generic webhook for "proposal waiting" and "node offline", with retry and exponential backoff and one shared HTTP client (from mango-waf). Strong for the demo because the approve flow becomes visible on a phone. Backend track; needs your webhook URL.
2. **Chat assistant, read-only (Phase E in `FEATURE_PHASES.md`):** about 3 to 4 hours after you provide the NVIDIA NIM key and model. Backend and dashboard panel; touches `backend/app.py` after alerts, so do it right after. Confirmable actions only if there is time left.
3. nginx snippet applied as an approved proposal, with `nginx -t` and automatic rollback.
4. Per-node hostnames with their own certificates.
5. Trust tiers (known-good sources get lenient limits), tied to the allowlist suggestions in Phase B3.
6. DNS steering instead of the platform list.
7. Browser peer-to-peer over WebRTC with the service worker loader.
8. Publisher sign-up and vetting, volunteer nodes.
9. Payments on Stellar for bytes served, with signed delivery receipts.
10. Apache and other web servers, WordPress plugin, Cloudflare Worker.

## After the hackathon (kept in `BACKLOG.md`)
eBPF/XDP fast path, challenge pages with a random delay and signed cookie, slow-connection and incomplete-handshake detection (investigate first), fast mesh sharing of block notices between a tenant's nodes, fingerprints where we terminate TLS, model v3, remaining Phase A to D items.

## Pitch wording
Anything not built is "next", never "done". Do not claim it is faster than a commercial CDN. Say what is different: an outbound-only agent, signed staged releases, and a shared signed threat ledger, which gatekeeper, tempesta and mango-waf do not have.
