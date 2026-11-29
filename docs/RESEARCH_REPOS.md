# Repos to research (listed 2026-11-24, research not started)

Goal: skim how each one works and note what cloudboot-ai can borrow or do better. Start only when asked.

For every repo, answer the same questions:
1. What does it do, and where does it run (kernel, proxy, app, cloud)?
2. How does it detect bad traffic (rules, limits, models, challenges)?
3. How does it react (drop, rate limit, challenge, block list)?
4. What could we adopt in the agent, backend or dashboard?
5. What do we already do better (outbound-only, signed releases, shared ledger)?

| # | Repo | Initial guess from the name (to confirm) | Link |
|---|---|---|---|
| 1 | gatekeeper (AltraMayor) | Kernel-level DDoS protection with policy and rate limits | https://github.com/AltraMayor/gatekeeper |
| 2 | Nginx-Lua-Anti-DDoS (C0nw0nk) | Nginx and Lua script that challenges visitors | https://github.com/C0nw0nk/Nginx-Lua-Anti-DDoS |
| 3 | DDoS-Ripper (palahsu) | An attack tool. Study only to see which traffic patterns our rules and replay tests should catch; never run it against anything we do not own | https://github.com/palahsu/DDoS-Ripper |
| 4 | tempesta (tempesta-tech) | Web accelerator and firewall in the Linux kernel | https://github.com/tempesta-tech/tempesta |
| 5 | vDDoS-Protection (duy13) | Reverse proxy DDoS protection with a challenge page | https://github.com/duy13/vDDoS-Protection |
| 6 | The-World-Is-Yours (theraw) | Unknown, check what it is | https://github.com/theraw/The-World-Is-Yours |
| 7 | mango-waf (hoangtuvungcao) | Web application firewall | https://github.com/hoangtuvungcao/mango-waf |
| 8 | strix (usestrix) | AI security testing agent | https://github.com/usestrix/strix |
| 9 | rea (morluto) | Unknown, check what it is | https://github.com/morluto/rea |
| 10 | Anthropic-Cybersecurity-Skills (mukul975) | Collection of security skills for AI agents | https://github.com/mukul975/Anthropic-Cybersecurity-Skills |
| 11 | SkillSpector (NVIDIA) | Scanner for agent skills | https://github.com/NVIDIA/SkillSpector |

## Output when research is done
A short comparison per repo, then a ranked list of ideas to adopt, each with effort and the part of cloudboot-ai it touches. Ideas worth building go into `docs/BACKLOG.md` or `docs/FEATURE_PHASES.md`.
