"""Publish an ALREADY BUILT and signed release (data/rel/<version>/ or dist/) to a backend, without rebuilding.

    python scripts/publish_release.py 0.1.3 [--rollout 100] [--backend https://api.cloudily.xyz] [--dir data/rel/0.1.3]

The maintainer token comes from RELEASE_ADMIN_TOKEN (environment) or deploy/.env; it is never printed. The backend verifies the manifest signature itself and
refuses anything the release key did not sign, and a published version can never be changed (publish a new version instead).
"""
import argparse
import os
import re
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("--rollout", type=int, default=0, help="percent of nodes on the channel offered it automatically (default 0; nodes on the manual policy are updated by an administrator)")
    ap.add_argument("--backend", default="https://api.cloudily.xyz")
    ap.add_argument("--dir", help="folder holding cloudily-agent-<arch>, release.json and release.json.sig (default data/rel/<version>)")
    a = ap.parse_args()
    d = Path(a.dir) if a.dir else ROOT / "data" / "rel" / a.version
    token = os.environ.get("RELEASE_ADMIN_TOKEN")
    if not token and (ROOT / "deploy" / ".env").exists():
        m = re.search(r"^RELEASE_ADMIN_TOKEN=(\S+)", (ROOT / "deploy" / ".env").read_text(), re.M)
        token = m.group(1) if m else None
    if not token:
        sys.exit("no RELEASE_ADMIN_TOKEN (environment or deploy/.env)")
    h = {"Authorization": f"Bearer {token}"}
    manifest = (d / "release.json").read_text()
    for arch in ("x86_64", "aarch64"):
        f = d / f"cloudily-agent-{arch}"
        r = requests.put(f"{a.backend}/v1/admin/releases/{a.version}/files/cloudily-agent-{arch}", data=f.read_bytes(), headers=h, timeout=300)
        if r.status_code == 409:
            print(f"  {arch}: already published (files of a published version are immutable)")
        else:
            r.raise_for_status()
            print(f"  {arch}: uploaded {len(f.read_bytes()) / 1e6:.1f} MB")
    r = requests.post(f"{a.backend}/v1/admin/releases", json={"manifest": manifest, "signature": (d / "release.json.sig").read_bytes().hex(), "rollout_percent": a.rollout},
                      headers=h, timeout=60)
    if r.status_code == 409:
        print("this version is already published; adjusting the rollout only")
        r = requests.patch(f"{a.backend}/v1/admin/releases/{a.version}", json={"rollout_percent": a.rollout}, headers=h, timeout=60)
    if not r.ok:
        sys.exit(f"publish failed: {r.status_code} {r.text}")
    print("published:", r.json())


if __name__ == "__main__":
    main()
