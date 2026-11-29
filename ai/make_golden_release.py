"""Dev tool: a signed release manifest built the way packaging/build_release.py builds it, with a TEST key, for the Rust updater's tests.
Writes tests/golden/rust/release.json: the test public key, the exact manifest text, its signature and a tiny fake ELF the manifest describes."""
import hashlib
import json
from pathlib import Path

from stellar_sdk import Keypair

ROOT = Path(__file__).resolve().parent.parent
key = Keypair.from_raw_ed25519_seed(bytes(range(7, 39)))
binary = b"\x7fELF" + bytes(range(10))                       # 14 bytes: enough to check size, hash and the ELF magic
manifest = json.dumps({
    "version": "0.2.0", "channel": "stable", "created": 1_795_000_000,
    "binaries": {"x86_64": {"file": "cloudily-agent-x86_64", "sha256": hashlib.sha256(binary).hexdigest(), "size": len(binary)},
                 "aarch64": {"file": "cloudily-agent-aarch64", "sha256": hashlib.sha256(binary + b"a").hexdigest(), "size": len(binary) + 1}},
}, sort_keys=True, separators=(",", ":"))
(ROOT / "tests" / "golden" / "rust" / "release.json").write_text(json.dumps({
    "pubkey": key.raw_public_key().hex(), "manifest": manifest, "signature": key.sign(manifest.encode()).hex(), "binary_x86_64_hex": binary.hex()}, indent=1))
print("wrote release.json")
