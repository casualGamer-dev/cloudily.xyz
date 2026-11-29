"""Build and sign cdn/site/manifest.json: every file under cdn/site/assets with its sha256, signed with the publisher's ed25519 key.
    python cdn/sign_manifest.py        (makes demo assets and a demo key on first run; the key stays out of git)
The browser verifies manifest.sig over the exact bytes of manifest.json with the public key in site/config.js, so peers can never change what a hash means."""
import base64
import hashlib
import json
import mimetypes
import os
import random
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).parent
SITE, ASSETS, KEY = HERE / "site", HERE / "site" / "assets", HERE / "demo-key.pem"


def load_key() -> Ed25519PrivateKey:
    if not KEY.exists():
        KEY.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return serialization.load_pem_private_key(KEY.read_bytes(), None)


def build() -> dict:
    ASSETS.mkdir(exist_ok=True)
    if not any(ASSETS.iterdir()):
        r = random.Random(7)
        (ASSETS / "small.bin").write_bytes(r.randbytes(200_000))
        (ASSETS / "big.bin").write_bytes(r.randbytes(3_000_000))
    files = {}
    for p in sorted(ASSETS.iterdir()):
        b = p.read_bytes()
        files[f"/assets/{p.name}"] = {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b), "type": mimetypes.guess_type(p.name)[0] or "application/octet-stream"}
    key = load_key()
    manifest = json.dumps({"site": "demo", "files": files}, sort_keys=True, indent=1).encode()
    (SITE / "manifest.json").write_bytes(manifest)
    (SITE / "manifest.sig").write_text(base64.b64encode(key.sign(manifest)).decode())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (SITE / "config.js").write_text(f'window.CDN_KEY = "{pub.hex()}";\n')
    return files


if __name__ == "__main__":
    for path, f in build().items():
        print(f"{path}  {f['size']:>9} bytes  {f['sha256'][:16]}")
