# Roadmap from the repo research (written 2026-11-28)

Source: `RESEARCH_GATEKEEPER_TEMPESTA.md` (details, reasoning), `RESEARCH_FINDINGS.md` (all 11 repos), track C of `HACKATHON_TIMELINE.md`. Both main repos are GPL: we take ideas and write our own code and wording, nothing is copied. A grep of `agent-rs/src` on 2026-11-28 found none of these items built yet.

Every item ships with a unit test and a replay check (`tests/replay_check.py`), goes out as a staged release, and gets a line in `STATUS.md`. Current rule catch rate on labelled attackers is 32%, so these are aimed at raising it.

## Phase 1: small wins (agent, about a day in total)
| # | Item | From | Where | Effort | Done when |
|---|---|---|---|---|---|
| 1.1 | **Check how block durations work today.** If fixed, add escalation: short first block, longer for repeat offenders, renewed only while the source stays bad | gatekeeper (decisions with lifetimes) | `defense.rs`, config | S-M | Second offence from one source gets a longer TTL in a test; replay shows no rise in false blocks |
| 1.2 | **Block on error responses:** many 404/403/401 from one source in a short time. First check whether `scanner` and `probing` already count response codes | tempesta `http_resp_code_block` | `logwatch.rs` | S | New rule fires on a replayed scan log; hit counts show in the node page |
| 1.3 | **Real client address behind the Cloudflare tunnel:** confirm web rules key on the forwarded address, not the tunnel's local one; write the test | tempesta `X-Forwarded-For` | `logwatch.rs` | S | Test with a tunnel-style log line blocks the real source |
| 1.4 | **Bogon source filter:** ignore or drop private and reserved sources on a public interface | gatekeeper example policy | `sensor.rs` / `allowlist.rs` | S | Spoofed private source is not scored or learned from; real LAN hosts on a private interface are unaffected |
| 1.5 | **Scanner user-agent list:** compare ours with tempesta's tool names, add missing ones in our own wording | tempesta `ua_block_rules.conf` | `rules.rs` | S | New names covered by a test |
| 1.6 | **Suggest `ratelimit match=syn` by default** (separate small budget for SYN, ICMP, fragments) | gatekeeper primary/secondary limits | rule suggestions, dashboard Rules page | S | New nodes see the suggestion; flood test shows established connections unaffected |

Order: 1.1 first (it changes false-positive cost for everything after), then 1.2 and 1.3 together, then 1.4 to 1.6.

## Phase 2: trust and visibility (agent + dashboard)
| # | Item | From | Effort | Notes |
|---|---|---|---|---|
| 2.1 | **Trust tiers:** known-good sources (allowlist, completed SSH logins, always-normal flows) get lenient limits, unknown normal, flagged strict | gatekeeper policy groups | M | Ties to the allowlist suggestions in `FEATURE_PHASES.md` B3 |
| 2.2 | **Keep a silent drop for attackers, error replies only for ordinary failures** when the CDN or challenge role arrives | tempesta classify-then-act | S | No change today; a rule to keep |
| 2.3 | **Mesh sharing of block notices** between one tenant's nodes, faster than the chain | gatekeeper GT to GK push | M-L | Must stay outbound-only: via the backend, not node to node |

## Phase 3: investigate before building
| # | Item | From | Why wait |
|---|---|---|---|
| 3.1 | **Slow-connection and incomplete-handshake detection** (many connections open with almost no data, handshakes never finished) | tempesta Frang limits | Invisible in access logs; needs per-connection data from capture. Run a test on recorded flows first |
| 3.2 | **Fingerprints where we terminate TLS** | tempesta client identity | Only matters once our CDN or nginx role terminates TLS |

## Phase 4: teams and invitations (backend + dashboard)
Today a `User` (Privy DID) has exactly one `tenant_id`, created on first login (`backend/db.py`, `user_ctx` in `backend/app.py`), so a tenant cannot have a second person. Plan:
| # | Item | Effort | Notes |
|---|---|---|---|
| 4.1 | **Roles on membership:** `owner`, `admin`, `viewer`. Viewer is read-only; admin manages nodes, rules, modes; owner also manages members, sharing and deletion. Enforce in one dependency used by every write route | M | Existing users become `owner` of their tenant |
| 4.2 | **Invitations:** owner/admin creates an invite (email or link, role, expiry 7 days, single use, token stored hashed); accepting it after Privy login adds the user to that tenant. Revoke and resend | M | Reuse the `EnrollToken` pattern for token generation and hashing |
| 4.3 | **Membership table** (`user_id`, `tenant_id`, `role`) replacing `User.tenant_id`, so one person can belong to several tenants; dashboard gets a tenant switcher | M | Schema is created on start with no migrations: needs a small one-off migration step first |
| 4.4 | **Members page** in Settings: list, change role, remove, pending invites. Last owner cannot be removed or demoted | S | |
| 4.5 | **Audit:** invite created/accepted/revoked, role changed, member removed, all actor-stamped in the audit log | S | Existing `audit()` helper |
| 4.6 | **Limits and safety:** max members per tenant, rate-limit invite creation, an invite never grants a higher role than the inviter's | S | `backend/limits.py` |
Later: MFA (Privy supports it), SSO, per-node access. Tests: tenant isolation across members, role enforcement on every write route, expired and reused invites.

## Not for us
Priority queueing for new flows under attack and kernel-level TCP termination need to sit in the packet path; we are an outbound-only agent and do not run in the packet path.

## Pitch line
Neither gatekeeper nor tempesta shares what one site learns with other operators. The shared, signed, tenant-aware ledger plus an agent that opens no port is what we have that they do not. Anything on this page not yet built is "next", never "done".

## Open question
Phase 1 and the Rules page items overlap with the open "Small things" in `BACKLOG.md` (live corroboration test, 10-minute silence after switching a rule on). Decide whether those go ahead of 1.4 to 1.6.
