"""Install end to end: a clean Debian container runs the exact command the dashboard shows, against the real backend.

    docker compose -f docker-compose.local.yml up -d --build backend     (needs ./dist from packaging/build_release.py)
    python tests/live/install_e2e.py

Checks: (1) normal install enrolls and the node shows up in the API; (2) a tampered binary (right SHA256SUMS, wrong bytes) is refused
and nothing is installed; (3) uninstall removes it. Systemd is not available in a container (--no-systemd); the real-systemd proof is on the Uno Q.
"""
import http.server
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid

import requests

API = os.environ.get("CLOUDILY_API", "http://127.0.0.1:9000")
FROM_CONTAINER = os.environ.get("CLOUDILY_API_FROM_CONTAINER", "http://host.docker.internal:9000")
DIST = pathlib.Path(__file__).resolve().parents[2] / "dist"
H = {"X-Dev-User": f"install-e2e-{uuid.uuid4().hex[:6]}"}
IMG = "debian:stable-slim"
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def box(script, extra=()):
    """Run a shell script in a fresh container (curl installed first); returns (exit code, output)."""
    full = "apt-get update -qq >/dev/null && apt-get install -qq -y curl ca-certificates >/dev/null 2>&1; " + script
    r = subprocess.run(["docker", "run", "--rm", "--add-host=host.docker.internal:host-gateway", *extra, IMG, "sh", "-c", full],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def token():
    return requests.post(API + "/v1/enrollment-tokens", headers=H).json()["token"]


assert (DIST / "SHA256SUMS").exists(), "run packaging/build_release.py first"

# 1. normal install
name = "e2e-" + uuid.uuid4().hex[:6]
code, out = box(f"curl -fsSL {FROM_CONTAINER}/install.sh | sh -s -- --token {token()} --name {name} --no-systemd --no-start; "
                "echo EXIT=$?; ls -l /usr/local/bin/cloudily-agent; id cloudily; /usr/local/bin/cloudily-agent version")
check("install succeeds", "EXIT=0" in out and "/usr/local/bin/cloudily-agent" in out, out[-600:])
nodes = requests.get(API + "/v1/nodes", headers=H).json()
check("node enrolled in backend", any(n.get("name") == name for n in (nodes if isinstance(nodes, list) else nodes.get("nodes", []))), str(nodes)[:300])

# 2. tampered download: real SHA256SUMS, modified binary, served from a throwaway http server
tmp = pathlib.Path(tempfile.mkdtemp())
for f in DIST.iterdir():
    shutil.copy2(f, tmp / f.name)
for f in tmp.glob("cloudily-agent-*"):
    f.write_bytes(f.read_bytes() + b"\x00tampered")
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(tmp), **k))
threading.Thread(target=srv.serve_forever, daemon=True).start()
code, out = box(f"CLOUDILY_DOWNLOAD_URL=http://host.docker.internal:{srv.server_port} sh -c 'curl -fsSL {FROM_CONTAINER}/install.sh | sh -s -- --token {token()} --no-systemd --no-start'; "
                "echo EXIT=$?; ls /usr/local/bin/cloudily-agent 2>&1; id cloudily 2>&1")
check("tampered binary refused", "checksum mismatch" in out and "EXIT=0" not in out, out[-600:])
check("nothing installed after refusal", "No such file" in out, out[-300:])
srv.shutdown()
shutil.rmtree(tmp, ignore_errors=True)

# 3. uninstall
code, out = box(f"curl -fsSL {FROM_CONTAINER}/install.sh | sh -s -- --token {token()} --no-systemd --no-start >/dev/null 2>&1; "
                f"curl -fsSL {FROM_CONTAINER}/install.sh | sh -s -- --uninstall --purge; echo EXIT=$?; ls /usr/local/bin/cloudily-agent 2>&1")
check("uninstall removes the binary", "EXIT=0" in out and "No such file" in out, out[-400:])

print("\nALL PASS" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
