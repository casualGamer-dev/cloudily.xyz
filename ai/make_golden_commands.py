"""Dev tool: signed platform commands built exactly like backend/app.py and verified like cloudboot/agent.py, for the Rust agent's tests.
Writes tests/golden/rust/commands.json: the pinned platform key, and commands whose params exercise key ordering, unicode escaping, floats, nesting."""
import json
import sys
from pathlib import Path

from stellar_sdk import Keypair

ROOT = Path(__file__).resolve().parent.parent
platform = Keypair.from_raw_ed25519_seed(bytes(range(100, 132)))
node_id = "node-abc123"
params = [
    {"family": "Syn", "flows": 50},
    {"z": 1, "a": {"y": [1, 2, {"b": None, "a": True}], "x": False}, "m": -7},
    {"name": "café ☃ \U0001f600", "q": 'a"b\c\n\t'},
    {"f": 5.0, "g": 0.1, "h": 1.5e-07, "i": 123456789.125, "n": 2 ** 40},
    {},
]
cmds = []
for i, p in enumerate(params):
    c = {"id": f"cmd{i}", "kind": ["simulate_attack", "unblock"][i % 2], "params": p, "expires": 1_900_000_000 + i}
    msg = f"{c['id']}:{node_id}:{c['kind']}:{json.dumps(c['params'], sort_keys=True, separators=(',', ':'))}:{c['expires']}"
    c.update(message=msg, signature=platform.sign(msg.encode()).hex())
    cmds.append(c)
tampered = dict(cmds[0], params={"family": "Syn", "flows": 51})
(ROOT / "tests" / "golden" / "rust" / "commands.json").write_text(json.dumps(
    {"platform_pubkey": platform.public_key, "node_id": node_id, "commands": cmds, "tampered": tampered}, indent=1))
print("wrote commands.json with", len(cmds), "commands")
