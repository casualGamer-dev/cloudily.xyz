# Research findings: the 11 repos (2026-11-24)

Depth: README, repo description and stats for all 11; file tree for mango-waf. Source code was not read, so "how it works" below is what the authors state, not verified behaviour. List and questions: `RESEARCH_REPOS.md`.

## Summary table
| Repo | Kind | Stars (Nov 2026) | What it is | Usefulness for us |
|---|---|---|---|---|
| gatekeeper | Network-level DDoS system (C, DPDK, GPL-3.0) | 1.7k | Edge servers (flow-based) enforce a centralised network policy that Grantor servers decide; for operators with real hardware | Idea only (central policy, distributed enforcement); cannot be reused |
| Nginx-Lua-Anti-DDoS | Nginx + Lua script | n/a | JavaScript challenge page, "under attack" mode like Cloudflare. README is stuffed with unrelated keywords, a sign of low quality | Challenge idea only |
| DDoS-Ripper | Attack tool (Python) | 3.0k | Sends flood traffic | Do not run. Our flood test and replay checks already cover the patterns we need |
| tempesta | Web accelerator + firewall in the Linux kernel (C, GPL-2.0) | 729 | HTTP/TLS stack inside the kernel, a load balancer, WAF and DDoS mitigation in one; integrates with nftables; actively maintained | Design reference for kernel fast path and limits |
| vDDoS-Protection | Reverse proxy (shell, nginx-based) | 523 | One-script install, master/slave mode, challenge pages; no licence file | Challenge pages, master/slave sync idea |
| The-World-Is-Yours | Nginx build (shell, Apache-2.0) | 103 | Builds nginx with ModSecurity, Naxsi, Lua, HTTP/3, tenant isolation and a cookie challenge, as a package | Useful when we do the nginx CDN snippet (how to inject and challenge) |
| **mango-waf** | Go WAF + DDoS shield (MIT) | 100 | **XDP/eBPF drop, P2P mesh that shares ban lists between VPSes, webhook alerts with retry, JS proof-of-work challenge, adaptive and behaviour detection, audit log, dashboard API** | **Closest to what we are building; best source of ideas** |
| strix | AI pentesting agents (Python, Apache-2.0) | 77k | Autonomous agents that attack an app, then validate with a proof of concept; CI integration | Not needed: owner decided not to run it on our code |
| rea | Reverse-engineering MCP (TypeScript) | 477k (looks implausibly high, unverified) | Agents analyse binaries and app behaviour | Not relevant; star count should not be trusted |
| Anthropic-Cybersecurity-Skills | 800+ agent skills mapped to MITRE ATT&CK, NIST, D3FEND (Python, Apache-2.0) | 37k | Community project, not affiliated with Anthropic; contains offensive material | Reference for mapping our rules to ATT&CK technique names |
| SkillSpector | Scanner for agent skills (NVIDIA, Apache-2.0) | 27k | Checks skills for malicious patterns, prompt injection and exfiltration before install | Not needed: owner decided not to run it on our code |

## What to adopt, ranked

1. **Alert delivery with retry and backoff (from mango-waf).** Validates Phase A. Take their points: one shared HTTP client, exponential backoff, no dropped messages. Effort: part of Phase A.
2. **Mesh sharing of ban lists (mango-waf, gossip over UDP).** We already share through the Stellar ledger, which is stronger (signed, auditable, tenant-aware) but slower and costs fees. A fast local channel between nodes of one tenant could carry short-lived "block now" notices, with the ledger as the record. Effort: medium; later.
3. **Kernel drop for the blocklist (mango-waf `xdp/`, tempesta).** Confirms the XDP item in `BACKLOG.md`; mango-waf's `xdp/mango_xdp.c` and `core/xdp.go` are worth reading when we start. Remember that their claim of "almost zero CPU" is unmeasured by us.
4. **Challenge instead of block for web traffic (mango-waf, vDDoS, Nginx-Lua).** A JavaScript or proof-of-work challenge is gentler than a block on uncertain sources and cuts false positives. Our agent only blocks. A challenge needs a place in the request path, so it fits the nginx snippet and the CDN role, not the outbound-only agent. Effort: large; after the demo.
5. **Adaptive thresholds and behaviour scoring (mango-waf `detection/adaptive.go`, `behavior.go`).** Matches our backlog item "per-node adaptive threshold". Read their approach before building ours.
6. **Fingerprints (mango-waf `fingerprint/`, tempesta's own fingerprints).** TLS and HTTP client fingerprints separate bots from browsers better than user-agent strings. We have no TLS visibility; log-based fields only. Medium effort, only where we terminate TLS.
7. **Dashboard features from mango-waf `api/`:** role-based access, an audit log (we have one), and per-country maps with GeoIP. A map of attackers is a good demo visual. Effort: small if we use a GeoIP database.
9. **ATT&CK names for our rules (Cybersecurity-Skills).** Each rule gets a technique ID (for example brute force, T1110) shown in the "explain this block" text from Phase B. Small effort, good for judges.

## What we already do better
- Outbound-only agent with no open port (mango-waf, tempesta and the nginx tools all sit in the request path, so a bug there takes the site down).
- Signed, staged releases with automatic rollback; kill switch and an off/approve/auto gate on every block.
- A shared threat ledger on Stellar with signed reports; mango-waf's mesh is a trusted cluster of the same owner.
- Replay checks against real logs with limits on false alarms.

## Cautions
- **mango-waf commits `certs/server.key` and a compiled binary** to the repo. Do not copy either; read the source rather than running its binary.
- Licences: gatekeeper (GPL-3.0) and tempesta (GPL-2.0) cannot be copied into our code; ideas only. vDDoS has no licence. mango-waf (MIT), The-World-Is-Yours, strix, SkillSpector (Apache-2.0) are safe to learn from and to reuse with attribution.
- The README claims (millions of requests per second, 200k connections, "100% accurate alerts") are not verified.

## Suggested next steps
1. Fold points from mango-waf's alert manager into Phase A.
2. Add a GeoIP attacker map and ATT&CK technique names to the dashboard (small, strong for the demo); decide before the 28th.
4. Read mango-waf `xdp/`, `detection/adaptive.go` and `cluster/gossip.go` in detail when we reach those backlog items.
