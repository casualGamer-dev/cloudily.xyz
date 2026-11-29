"""Dev tool: signed rule sets built exactly like backend/rules.py build_ruleset(), for the Rust agent's tests.
Writes tests/golden/rust/ruleset.json: the pinned platform key and a few documents (normal, kill switch, empty) plus a tampered one."""
import json
from pathlib import Path

from stellar_sdk import Keypair

ROOT = Path(__file__).resolve().parent.parent
platform = Keypair.from_raw_ed25519_seed(bytes(range(100, 132)))     # same key as commands.json
node_id = "node-abc123"


def signed(seq, mode, kill, allow, rules):
    body = {"mode": mode, "kill": kill, "allow": allow, "rules": rules}
    msg = f"ruleset:{node_id}:{seq}:{json.dumps(body, sort_keys=True, separators=(',', ':'))}"
    return {"seq": seq, **body, "signature": platform.sign(msg.encode()).hex(), "message": msg}


rules = [
    {"id": "r0000000000000001", "kind": "block", "target": "203.0.113.5", "params": {}, "expires": 1_900_000_000},
    {"id": "r0000000000000002", "kind": "block", "target": "198.51.100.0/24", "params": {}, "expires": 0},
    {"id": "r0000000000000003", "kind": "ratelimit", "target": "ssh-syn", "params": {"match": "syn", "port": 22, "rate": 10, "burst": 20}, "expires": 1_900_000_000},
    {"id": "r0000000000000004", "kind": "ratelimit", "target": "conns", "params": {"match": "conn", "port": 443, "max": 200}, "expires": 1_900_000_000},
]
docs = {
    "normal": signed(1_795_000_000_123, "auto", False, ["192.0.2.0/24", "203.0.113.200/32"], rules),
    "kill": signed(1_795_000_000_456, "off", True, [], []),
    "empty": signed(1_795_000_000_001, "approve", False, [], []),
}
tampered = dict(docs["normal"], rules=rules[:1])
(ROOT / "tests" / "golden" / "rust" / "ruleset.json").write_text(json.dumps(
    {"platform_pubkey": platform.public_key, "node_id": node_id, "docs": docs, "tampered": tampered}, indent=1))
print("wrote ruleset.json with", len(docs), "documents")
