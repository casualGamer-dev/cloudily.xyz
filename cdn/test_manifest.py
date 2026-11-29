"""Runnable check: the signed manifest verifies, and a changed manifest or a changed file does not.   python cdn/test_manifest.py"""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import sign_manifest

SITE = Path(sign_manifest.SITE)


def demo():
    sign_manifest.build()
    raw = (SITE / "manifest.json").read_bytes()
    sig = base64.b64decode((SITE / "manifest.sig").read_text())
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex((SITE / "config.js").read_text().split('"')[1]))
    pub.verify(sig, raw)                                   # the real manifest verifies
    try:
        pub.verify(sig, raw.replace(b"small.bin", b"evil.bin"))
        raise AssertionError("a changed manifest verified")
    except InvalidSignature:
        pass
    for path, f in json.loads(raw)["files"].items():       # every listed file matches its hash, a flipped byte does not
        b = (SITE / path.lstrip("/")).read_bytes()
        assert hashlib.sha256(b).hexdigest() == f["sha256"]
        assert hashlib.sha256(b"x" + b[1:]).hexdigest() != f["sha256"]
    print("ok")


if __name__ == "__main__":
    demo()
