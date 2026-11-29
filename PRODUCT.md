# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
First audience: hackathon judges watching a live demo, often on a projector, with about two minutes to understand what it is. Later audience: a server owner (solo admin or small team, single user per tenant) who checks on their servers quickly and, in an emergency, needs to stop or approve something fast.

## Product Purpose
cloudily.xyz is a decentralized immune system for servers. A small outbound-only agent runs on each server, reads its traffic and logs, recognises attacks (a neural-network detector for floods plus rules for SSH guessing, port and SYN scans and web scanners) and shares what it learns through a Stellar/Soroban contract, so other nodes can block an attacker before it reaches them. This dashboard is the owner's control room: fleet, node health, detections, firewall rules, federated learning, audit log, settings. Success: an owner trusts it enough to leave it running, and always knows what it did and why.

## Positioning
The agent opens no port and the owner stays in the loop: three modes (off, approve, auto), every rule editable, disableable and revocable, a tenant-wide kill switch, signed staged updates. Detection knowledge is shared through a public chain, not a vendor's private cloud.

## Operating Context
Operators use it beside a terminal and the server's own logs. Nodes call the platform; nothing connects to customer servers. Real data exists today from one VPS node (`vps-collector`): flows scored, rule detections with reasons, update trail, per-rule hit counts.

## Capabilities and Constraints
Pages and routes (Next.js app): Fleet (`/`), node page (`/nodes/[id]`), Firewall rules (`/rules`), Threats (`/threats`), Federated learning (`/learning`), Audit log (`/audit`), Settings (`/settings`), plus the Privy sign-in. Wording of safety controls (modes, kill switch, approve/revoke) must stay unambiguous. Terms used: node, mode (off/approve/auto), rule states (pending, active, disabled, revoked, rejected, expired), flagged share, peer confirmation. Login is Privy; the dashboard is served at app.cloudily.xyz behind a Cloudflare tunnel.

## Brand Commitments
None binding. The name cloudily.xyz and the tagline "Network immune system" exist; the user said the whole visual identity may be replaced.

## Evidence on Hand
Real detections, event trail and metrics from the VPS node (see the node page). Absences future work must not fabricate: no customers, no testimonials, no uptime or accuracy claims beyond measured numbers (the model flags 0.0% of normal traffic on the VPS; rules caught 51 of 160 labelled attackers in the replay check).

## Product Principles
1. The owner is always in control and always informed: say what the system did, why, and how to undo it.
2. Show real evidence, never invented numbers.
3. An emergency action is never more than one obvious step away.
4. Quiet when healthy, loud only when something needs a decision.
5. The first two minutes must explain the product without a guide.

## Accessibility & Inclusion
No product-specific requirement recorded; follow WCAG AA contrast and keyboard operability, and never carry state in colour alone (modes and rule states need text).
