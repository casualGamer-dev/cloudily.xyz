# threatshare

Local mitigation backends used by `cloudboot/node.py` when a threat is confirmed.

## Contents
- `defense.py` — firewall backends (Windows Firewall / nftables / iptables / pf), TTL-bounded blocks, private-range allowlist. See `FIREWALL_BACKENDS.md` at the repo root.

Threat reporting, confirmation, and peer sync now go through `cloudboot/chain.py` and the Soroban `ThreatShare` contract (`soroban/`), not this module.
