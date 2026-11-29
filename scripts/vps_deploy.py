"""Deploy the platform to the VPS over SSH: committed code (git archive), the signed dist/ and deploy/.env, then `docker compose up -d --build`.

    python scripts/vps_deploy.py status            what is running there (read-only)
    python scripts/vps_deploy.py deploy            upload and (re)build and start: backend, db, dashboard (+ our own tunnel container if deploy/.env has a token)
    python scripts/vps_deploy.py logs [service]    the last log lines
    python scripts/vps_deploy.py exec "command"    run one command on the VPS
    python scripts/vps_deploy.py agent             install the agent on the VPS through the real installer (token from 'vps details.md': a line `enrollment token = enr_...`)
    python scripts/vps_deploy.py collector         install the flow recorder next to it (training data, size-capped; needs the agent installed first)
    python scripts/vps_deploy.py data              how much training data has been recorded

Reads host, user and private key from 'vps details.md' in the repo root (git-ignored: it holds the key). Nothing about the key is ever printed.
This host is SHARED with other projects: this script only touches the directory ~/cloudily and the docker compose project named `cloudily`.
"""
import gzip
import io
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import paramiko

ROOT = Path(__file__).resolve().parent.parent
REMOTE = "/home/ubuntu/cloudily"


def connect():
    text = (ROOT / "vps details.md").read_text(encoding="utf-8")
    host = re.search(r"ip address\s*=\s*(\S+)", text).group(1)
    user = re.search(r"user\s*=\s*(\S+)", text).group(1)
    body = text.split("-----BEGIN RSA PRIVATE KEY-----")[1].split("-----END RSA PRIVATE KEY-----")[0]
    b64 = "".join(body.split())          # a paste can split a base64 line: rebuild the body and wrap it at 64 again
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END RSA PRIVATE KEY-----\n"
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(host, username=user, pkey=paramiko.RSAKey.from_private_key(io.StringIO(pem)), timeout=20, banner_timeout=20, auth_timeout=20)
    print(f"connected to {host} ({socket.gethostbyname(host)}) as {user}")
    return ssh


def run(ssh, cmd, timeout=900, show=True):
    _, o, e = ssh.exec_command(cmd, timeout=timeout, get_pty=False)
    out = o.read().decode() + e.read().decode()
    if show:
        print(out.rstrip().encode("ascii", "replace").decode())   # remote output can hold characters a Windows console cannot print
    return out


def compose(profile=""):
    return f"cd {REMOTE} && docker compose --env-file deploy/.env {profile}"


# what each image is built from: a change outside these paths and the files of the other service rebuilds everything (deploy/, docker-compose.yml, ...)
BACKEND_PATHS = ("backend/", "cloudboot/__init__.py", "cloudboot/chain.py", "packaging/install.sh", "packaging/release-pubkey.hex")
DASHBOARD_PATHS = ("dashboard/",)
IGNORED_PATHS = ("docs/", "tests/", "agent-rs/", "ai/", "soroban/", "models/", "data/", "spikes/", "scripts/", "cdn/", "README.md", "STATUS.md", "DESIGN.md", "PRODUCT.md")   # not part of either image


def services_to_build(ssh):
    """Rebuild only what changed since the commit last deployed (kept in ~/cloudily/.deployed_sha); anything unclear rebuilds everything."""
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    last = run(ssh, f"cat {REMOTE}/.deployed_sha 2>/dev/null", show=False).strip()
    r = subprocess.run(["git", "diff", "--name-only", last, head], cwd=ROOT, capture_output=True, text=True) if re.fullmatch(r"[0-9a-f]{40}", last) else None
    if not r or r.returncode:
        return head, ["backend", "dashboard"]
    svc = set()
    for f in r.stdout.split():
        if f.startswith(DASHBOARD_PATHS):
            svc.add("dashboard")
        elif f.startswith(BACKEND_PATHS):
            svc.add("backend")
        elif not f.startswith(IGNORED_PATHS):
            return head, ["backend", "dashboard"]
    return head, sorted(svc)


def deploy(ssh):
    t0 = time.time()
    lap = lambda what: print(f"[{time.time() - t0:5.0f}s] {what}")
    env = ROOT / "deploy" / ".env"
    if not env.exists():
        sys.exit("deploy/.env is missing (see deploy/.env.example)")
    own_tunnel = bool(re.search(r"^CLOUDFLARE_TUNNEL_TOKEN=\S+", env.read_text(), re.M))   # no token: the host's existing cloudflared is the way in
    dist = ROOT / "dist"
    if not (dist / "SHA256SUMS.sig").exists():
        sys.exit("dist/ is not a signed release: run python packaging/build_release.py first")
    # 1. what is committed (not what happens to be in the working copy), as a tarball
    tar_bytes = subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=ROOT, capture_output=True, check=True).stdout
    buf = io.BytesIO(tar_bytes)
    with tarfile.open(fileobj=buf, mode="a") as t:                  # plus the signed release files and the (secret) env file
        for f in dist.iterdir():
            t.add(f, arcname=f"dist/{f.name}")
        t.add(env, arcname="deploy/.env")
    tmp = Path(tempfile.mkdtemp()) / "cloudily.tar.gz"
    tmp.write_bytes(gzip.compress(buf.getvalue(), 6))
    print(f"uploading {tmp.stat().st_size / 1e6:.1f} MB")
    run(ssh, f"mkdir -p {REMOTE}", show=False)
    sftp = ssh.open_sftp()
    sftp.put(str(tmp), "/tmp/cloudily.tar.gz")
    sftp.close()
    lap("uploaded")
    head, svc = services_to_build(ssh)          # compared against the previous .deployed_sha, so read it before the new files land
    run(ssh, f"cd {REMOTE} && tar xzf /tmp/cloudily.tar.gz && rm /tmp/cloudily.tar.gz && chmod 600 deploy/.env", show=False)
    # 2. build (natively for arm64) and start
    prof = "--profile tunnel" if own_tunnel else ""
    print("building:", ", ".join(svc) or "nothing (no image input changed)")
    if svc:
        run(ssh, f"{compose(prof)} up -d --build {' '.join(svc)} 2>&1 | tail -25", timeout=1800)
    lap("built and started")
    # wait for the services we touched instead of guessing a delay
    urls = {"backend": "http://127.0.0.1:9000/health", "dashboard": "http://127.0.0.1:3002/"}
    ok = True
    for name in svc:
        out = run(ssh, f"for i in $(seq 1 60); do c=$(curl -s -m 3 -o /dev/null -w '%{{http_code}}' {urls[name]}); [ \"$c\" = 200 ] && break; sleep 1; done; echo {name} $c", show=False).strip()
        print(out)
        ok &= out.endswith("200")
    lap("healthy" if ok else "NOT healthy")
    if ok:
        run(ssh, f"echo {head} > {REMOTE}/.deployed_sha", show=False)       # only a healthy deploy moves the marker
    print("the way in:", "our own cloudflared container" if own_tunnel else "the host's cloudflared: api -> http://localhost:9000, app -> http://localhost:3002 in its Cloudflare tunnel")


def install_agent(ssh):
    text = (ROOT / "vps details.md").read_text(encoding="utf-8")
    m = re.search(r"enrollment token\s*=\s*(enr_[A-Za-z0-9_-]+)", text)
    if not m:
        sys.exit("no `enrollment token = enr_...` line in 'vps details.md' yet (create one on the dashboard's Fleet page)")
    iface = run(ssh, "ip route show default | awk '{print $5}' | head -1", show=False).strip()
    out = run(ssh, f"curl -fsSL https://api.cloudily.xyz/install.sh | sudo sh -s -- --token {m.group(1)} --name vps-collector 2>&1 | tail -12", timeout=300, show=False)
    print(out.replace(m.group(1), "enr_***").rstrip())
    # capture the main interface only: Docker bridges and veth pairs would count every flow twice
    run(ssh, f"sudo grep -q '^CAPTURE_IFACE=' /etc/cloudily/agent.env || echo 'CAPTURE_IFACE={iface}' | sudo tee -a /etc/cloudily/agent.env >/dev/null; sudo systemctl restart cloudily-agent; sleep 6; systemctl is-active cloudily-agent; sudo journalctl -u cloudily-agent --no-pager -n 6 | cut -c1-200")


def install_collector(ssh):
    sftp = ssh.open_sftp()
    for local, remote in (("flowdump.sh", "/tmp/flowdump.sh"), ("cloudily-flowdump.service", "/tmp/cloudily-flowdump.service")):
        data = (ROOT / "packaging" / "collector" / local).read_bytes().replace(b"\r\n", b"\n")   # the files must reach Linux with LF endings
        with sftp.open(remote, "wb") as f:
            f.write(data)
    sftp.close()
    run(ssh, "sudo install -d -o cloudily -g cloudily -m 0750 /var/lib/cloudily/dumps && sudo mkdir -p /usr/local/lib/cloudily && sudo install -m 0755 /tmp/flowdump.sh /usr/local/lib/cloudily/flowdump.sh && sudo install -m 0644 /tmp/cloudily-flowdump.service /etc/systemd/system/cloudily-flowdump.service "
              "&& sudo systemctl daemon-reload && sudo systemctl enable --now cloudily-flowdump && sleep 8 && systemctl is-active cloudily-flowdump && sudo ls -la /var/lib/cloudily/dumps")


def fetch_logs(ssh):
    """Copy the server's auth and nginx access logs (rotated and compressed ones too) to data/vps/logs/ (git-ignored: they hold visitors' addresses)."""
    out = ROOT / "data" / "vps" / "logs"
    out.mkdir(parents=True, exist_ok=True)
    listing = run(ssh, "sudo sh -c 'ls -1 /var/log/auth.log* /var/log/secure* /var/log/nginx/access.log* 2>/dev/null'", show=False).split()
    total = 0
    for remote in listing:
        name = remote.replace("/var/log/", "").replace("/", "_")
        _, o, _ = ssh.exec_command(f"sudo cat {remote}")
        data = o.read()
        (out / name).write_bytes(data)
        total += len(data)
        print(f"  {name}: {len(data) / 1e3:.0f} KB")
    print(f"{len(listing)} files, {total / 1e6:.1f} MB -> {out}")


def fetch_flows(ssh):
    """Copy the recorded flow files to data/vps/flows/ (git-ignored). Old copies of files that still exist there are replaced."""
    out = ROOT / "data" / "vps" / "flows"
    out.mkdir(parents=True, exist_ok=True)
    names = [n for n in run(ssh, "sudo ls -1 /var/lib/cloudily/dumps/", show=False).split() if n.startswith("flows-")]
    for n in names:
        _, o, _ = ssh.exec_command(f"sudo cat /var/lib/cloudily/dumps/{n}")
        data = o.read()
        (out / n).write_bytes(data)
        print(f"  {n}: {len(data) / 1e6:.1f} MB")
    print(f"{len(names)} files -> {out}")


LOG_DROPIN = "[Service]\nSupplementaryGroups=adm\n"      # on Ubuntu/Debian the `adm` group may read /var/log/auth.log and the nginx logs


def enable_logs(ssh):
    """Let the agent read the server's SSH and web logs: the adm group for its service, and the log paths in its settings. Reads only; nothing is blocked in off mode."""
    sftp = ssh.open_sftp()
    with sftp.open("/tmp/logs.conf", "wb") as f:
        f.write(LOG_DROPIN.encode())
    sftp.close()
    run(ssh, "sudo mkdir -p /etc/systemd/system/cloudily-agent.service.d && sudo install -m 0644 /tmp/logs.conf /etc/systemd/system/cloudily-agent.service.d/logs.conf"
             " && (sudo grep -q '^CLOUDILY_LOGS=' /etc/cloudily/agent.env || echo 'CLOUDILY_LOGS=/var/log/auth.log,/var/log/nginx/access.log' | sudo tee -a /etc/cloudily/agent.env >/dev/null)"
             " && sudo systemctl daemon-reload && sudo systemctl restart cloudily-agent && sleep 8 && systemctl is-active cloudily-agent"
             " && sudo journalctl -u cloudily-agent --no-pager -n 8 | grep -i -E 'logs:|error|denied' | cut -c1-200")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    ssh = connect()
    if cmd == "status":
        run(ssh, f"hostname; free -h | head -2; cd {REMOTE} 2>/dev/null && docker compose --env-file deploy/.env ps 2>&1 | head -12 || echo 'not deployed yet'")
    elif cmd == "deploy":
        deploy(ssh)
    elif cmd == "logs":
        run(ssh, f"{compose()} logs --tail 40 {sys.argv[2] if len(sys.argv) > 2 else ''} 2>&1 | tail -60")
    elif cmd == "agent":
        install_agent(ssh)
    elif cmd == "collector":
        install_collector(ssh)
    elif cmd == "data":
        run(ssh, "sudo du -sh /var/lib/cloudily/dumps; sudo ls -la /var/lib/cloudily/dumps | tail -8; for f in $(sudo ls -1 /var/lib/cloudily/dumps/*.csv* 2>/dev/null | tail -3); do echo \"$f: $(sudo sh -c \"(zcat -f $f 2>/dev/null || cat $f) | wc -l\") flows\"; done")
    elif cmd == "enable-logs":
        enable_logs(ssh)
    elif cmd == "fetch-flows":
        fetch_flows(ssh)
    elif cmd == "fetch-logs":
        fetch_logs(ssh)
    elif cmd == "exec":
        run(ssh, sys.argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
