# cloudily.xyz: status

Updated 2026-11-23. Plan and measured results: `AGENT_ROADMAP.md`. Architecture and decisions: `REDESIGN_PLAN.md`. How to deploy: `DEPLOYMENT.md`.

## Built and verified

| Piece | What | Verified how |
|---|---|---|
| **Rust agent** (`agent-rs/`) | The production agent: one static binary (3.7 MB aarch64, 4.3 MB x86_64, models embedded), outbound-only, about 14 MB RAM and 11% of one core at 300 flows/s on the Uno Q. Raw packet capture, flow meter, detector, firewall (nftables, iptables fallback, crash recovery), guarded learning, Soroban client, federated sync | 44 Rust tests incl. golden parity with the Python agent (byte-exact Soroban transactions); Python-vs-Rust stress comparison and 60-minute soak on the Uno Q; real-kernel firewall tests; 4-container federation test; PC-to-board federation test |
| **Installer** (`packaging/`) | `install.sh` (checksum check, dedicated unprivileged user, enrollment, hardened systemd unit with only CAP_NET_RAW and CAP_NET_ADMIN, rollback, uninstall), served by the backend at `/install.sh` and `/dl` | Clean Debian container against the real backend (incl. a tampered binary refused); on the Uno Q under real systemd (captured packets, created its own nftables rule, blocked a real address) |
| **Python agent** (`cloudboot/`) | Reference and demo implementation, same behaviour; no PyTorch (numpy MLP) | 49 Python tests; `python run.py demo` on Stellar testnet |
| **Backend** (`backend/`) | Tenants, Privy login (JWT), enrollment tokens, node API keys, tenant-isolated API, telemetry ingest that drops IPs, signed config/commands, **signing policy** (a node wallet signs only `report`/`submit_model_update` on our contract), artifact store, chain mirror, retention cleanup, installer + downloads | `tests/test_backend.py`; testnet runs with **real Privy wallets**; runs in Docker against Postgres |
| **Dashboard** (`dashboard/`) | Reads only the backend: login, fleet, add-node token + install command, node page, threats, federated learning, audit log, settings | `next build`; driven in a real browser against the real backend |
| **Contract** (`soroban/`) | `report`, admin-only `set_current_model`/`advance_round`, contract-owned rounds, one submission per contributor per round. Testnet: `CD2P7P734SXMFERKQ66JADDK663TM2D5FT7UTDAAFAFOGCAX7LLOIA4M` | 3 Rust tests; used by every federation test |
| **Aggregator** (`aggregator.py`) | Verified submissions, capped sample weights, FedAvg, commits the global model | testnet demo |

## Not verified (do before real customers)
- **The detector is not safe to block with.** First live measurement (2026-11-23): 267 benign flows flagged per 1,000 on the Uno Q (lab test: 0.37). It flags ordinary TCP connections. Phase 0 of the roadmap (feature parity check, retrain with real benign flows) fixes this; until then keep enforcement off or behind a human decision.
- **Release signing key** does not exist yet (the installer verifies a signature when one is configured); today the checksum only proves the download is intact. Planned for final deployment.
- **Real Privy login in the dashboard** and **Privy wallet policies** (configured in Privy's dashboard, not set).
- **Crypto in the Rust agent's TLS stack** (`rustls-rustcrypto`, alpha, unaudited): swap for a reviewed provider before production.
- **Fleet scale**: no load test with thousands of nodes; no security review; Caddy/Let's Encrypt untested; publishing cost is about 0.036 XLM per report until batching exists.
- Soroban contract on mainnet; node wallet funding without friendbot; a fee policy.
- The Uno Q reset twice unexplained during long runs (no panic or thermal event; suspected power supply).

## Known product gaps
- Detector recall: Syn 13.5%, UDP-lag 27.7%, WebDDoS 0%. Scoring is per flow, not per source.
- No rate limiting or log-based (L7) detection yet (Phase 4).
- Database schema is created on start (no migrations); one tenant per user; no billing; the backend can sign as any node within the signing policy (accepted for v1, revisit before mainnet).
- Business: trademark, hosted-service terms and data-processing agreement, pricing, onboarding docs.
