"""Build, sign and (optionally) publish an agent release. Run by the maintainer only; customers need nothing but curl and sh.

    python packaging/build_release.py                              build both architectures into dist/, sign, write the manifest
    python packaging/build_release.py --version 0.2.0 --channel beta
    python packaging/build_release.py --publish http://127.0.0.1:9000 --rollout 10     also upload to a backend, offered to 10% of nodes
    python packaging/build_release.py --unsigned                   development only: skip signing (the backend and agents will refuse it)

Signing key: CLOUDILY_SIGNING_KEY, default ~/.cloudily/release-key.pem (ed25519, OpenSSL 3). Keep the PRIVATE key offline and backed up: whoever holds it can
ship code to every node. Generate once:  openssl genpkey -algorithm ed25519 -out release-key.pem && openssl pkey -in release-key.pem -pubout -outform DER | tail -c 32 | xxd -p
and put the 64 hex characters in packaging/release-pubkey.hex (compiled into the agent and the installer).
Publishing needs RELEASE_ADMIN_TOKEN (the backend's maintainer token).

Outputs in dist/: cloudily-agent-<arch>, SHA256SUMS(+.sig) for install.sh, release.json(+.sig) = the manifest the updater verifies.
Needs Rust with the musl targets (rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl); lld ships with rustc, so this builds from Windows too.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
TARGETS = {"x86_64": "x86_64-unknown-linux-musl", "aarch64": "aarch64-unknown-linux-musl"}


def sign(path: Path, key: Path) -> str:
    out = path.with_name(path.name + ".sig")
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(path), "-out", str(out)], check=True)
    return out.read_bytes().hex()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="release version, e.g. 0.2.0 (default: the one in agent-rs/Cargo.toml)")
    ap.add_argument("--channel", default="stable", choices=["stable", "beta"])
    ap.add_argument("--unsigned", action="store_true")
    ap.add_argument("--publish", metavar="BACKEND_URL")
    ap.add_argument("--rollout", type=int, default=0, help="percent of nodes offered it when publishing (default 0: nobody until you raise it)")
    ap.add_argument("--crash", action="store_true", help="TEST ONLY: a build that exits at start, to prove the rollback")
    a = ap.parse_args()
    cargo_version = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "agent-rs" / "Cargo.toml").read_text(), re.M).group(1)
    version = a.version or cargo_version
    key = Path(os.environ.get("CLOUDILY_SIGNING_KEY", Path.home() / ".cloudily" / "release-key.pem"))
    if not a.unsigned and not key.is_file():
        sys.exit(f"no signing key at {key} (set CLOUDILY_SIGNING_KEY, or pass --unsigned for a development build)")
    env = dict(os.environ, CLOUDILY_RELEASE_VERSION=version)
    if a.crash:
        env["CLOUDILY_TEST_CRASH"] = "1"
    DIST.mkdir(exist_ok=True)
    for f in DIST.iterdir():
        f.unlink()
    for arch, target in TARGETS.items():
        print(f"building {arch} ({target}) version {version} ...", flush=True)
        subprocess.run(["cargo", "build", "--release", "--target", target], cwd=ROOT / "agent-rs", check=True, env=env)
        shutil.copy2(ROOT / "agent-rs" / "target" / target / "release" / "cloudily-agent", DIST / f"cloudily-agent-{arch}")
    sums = "".join(f"{hashlib.sha256((DIST / f'cloudily-agent-{x}').read_bytes()).hexdigest()}  cloudily-agent-{x}\n" for x in TARGETS)
    (DIST / "SHA256SUMS").write_bytes(sums.encode())            # bytes, not write_text: text mode would write CRLF on Windows
    manifest = json.dumps({"version": version, "channel": a.channel, "created": int(time.time()),
                           "binaries": {x: {"file": f"cloudily-agent-{x}", "sha256": hashlib.sha256((DIST / f"cloudily-agent-{x}").read_bytes()).hexdigest(),
                                            "size": (DIST / f"cloudily-agent-{x}").stat().st_size} for x in TARGETS}}, sort_keys=True, separators=(",", ":"))
    (DIST / "release.json").write_bytes(manifest.encode())
    sig = ""
    if a.unsigned:
        print("NOT SIGNED (--unsigned): install.sh will refuse it unless --no-verify-signature is passed, and agents and the backend will refuse the manifest")
    else:
        sign(DIST / "SHA256SUMS", key)
        sig = sign(DIST / "release.json", key)
        print(f"signed SHA256SUMS and release.json with {key}")
    for f in sorted(DIST.iterdir()):
        print(f"  {f.name:28} {f.stat().st_size / 1e6:6.2f} MB")
    if a.publish:
        import requests
        tok = os.environ.get("RELEASE_ADMIN_TOKEN") or sys.exit("set RELEASE_ADMIN_TOKEN to publish")
        h = {"Authorization": f"Bearer {tok}"}
        if a.unsigned:
            sys.exit("refusing to publish an unsigned release")
        for x in TARGETS:
            r = requests.put(f"{a.publish}/v1/admin/releases/{version}/files/cloudily-agent-{x}", data=(DIST / f"cloudily-agent-{x}").read_bytes(), headers=h, timeout=300)
            r.raise_for_status()
        r = requests.post(f"{a.publish}/v1/admin/releases", json={"manifest": manifest, "signature": sig, "rollout_percent": a.rollout}, headers=h, timeout=60)
        if not r.ok:
            sys.exit(f"publish failed: {r.status_code} {r.text}")
        print(f"published {version} ({a.channel}) to {a.publish}, offered to {a.rollout}% of nodes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
