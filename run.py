"""cloudily.xyz launcher.

  python run.py backend      start the platform backend on :9000 (dev mode)
  python run.py demo         whole platform on Stellar testnet: backend + 4 agents of 2 customers + aggregator round

Agents are started with `python -m cloudboot.agent enroll/run` (see DEPLOYMENT.md).
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent


def load_env(path: Path = ROOT / ".env"):
    for line in path.read_text().splitlines() if path.exists() else []:
        k, sep, v = line.partition("=")
        if sep and v.strip() and not k.startswith("#"):
            os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


def wait_for(url: str, timeout: int = 60):
    t = time.time()
    while time.time() - t < timeout:
        try:
            requests.get(url, timeout=2).raise_for_status()
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError(f"{url} did not come up")


def listening(pid: int) -> list:
    import psutil
    try:
        return [c.laddr for c in psutil.Process(pid).net_connections(kind="inet") if c.status == "LISTEN"]
    except psutil.Error:
        return []


def demo(family: str = "Syn") -> dict:
    load_env()
    work = Path(tempfile.mkdtemp(prefix="cloudily-demo-"))
    external = os.getenv("DEMO_BACKEND", "").rstrip("/")   # use an already running stack (docker-compose.local.yml) instead of starting a backend
    port, base = 9100, external or "http://127.0.0.1:9100"
    svc = os.getenv("DEMO_AGGREGATOR_TOKEN", "local-aggregator-token" if external else "demo-aggregator-token")
    env = {**os.environ, "CLOUDILY_ENV": "dev", "DATABASE_URL": f"sqlite:///{(work / 'db.sqlite').as_posix()}",
           "PUBLIC_URL": base, "STORAGE_DIR": str(work / "artifacts"), "AGGREGATOR_TOKEN": svc, "MIRROR_SEC": "5", "PYTHONPATH": str(ROOT)}
    procs, result, t0 = [], {}, time.time()
    log = lambda m: print(f"[{time.time() - t0:5.1f}s] {m}", flush=True)
    run_id = int(time.time())   # fresh customers every run, so a persistent backend's old nodes are never picked up
    dash = lambda user: {"X-Dev-User": f"{user}-{run_id}"}
    try:
        if not external:
            procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app:app", "--port", str(port), "--log-level", "warning"],
                                          cwd=ROOT, env=env))
        wait_for(base + "/health")
        log(f"backend up ({'Privy' if env.get('PRIVY_APP_ID') else 'dev'} wallets)")

        for user in ("acme", "globex"):   # two separate customers, both opted in to sharing
            requests.patch(base + "/v1/tenant", json={"sharing": True}, headers=dash(user), timeout=30).raise_for_status()

        def start_agent(user: str, name: str):
            tok = requests.post(base + "/v1/enrollment-tokens", headers=dash(user), timeout=30).json()["token"]
            aenv = {**env, "CLOUDBOOT_HOME": str(work / name), "SENSOR": "replay", "POLL_SEC": "2", "CONFIG_SEC": "2",
                    "TELEMETRY_SEC": "2", "PUBLISH_DELAY_SEC": "1"}
            subprocess.run([sys.executable, "-m", "cloudboot.agent", "enroll", "--token", tok, "--backend", base, "--name", name],
                           cwd=ROOT, env=aenv, check=True, capture_output=True, timeout=180)
            p = subprocess.Popen([sys.executable, "-m", "cloudboot.agent", "run"], cwd=ROOT, env=aenv,
                                 stdout=open(work / f"{name}.log", "w"), stderr=subprocess.STDOUT)
            procs.append(p)
            nodes = requests.get(base + "/v1/nodes", headers=dash(user), timeout=30).json()
            node = next(n for n in nodes if n["name"] == name)
            requests.patch(f"{base}/v1/nodes/{node['id']}/config", json={"min_confirmations": 1}, headers=dash(user), timeout=30)
            return p, node["id"]

        pa, na = start_agent("acme", "a")
        pb, nb = start_agent("globex", "b")
        pc, nc = start_agent("globex", "c")
        log("3 agents enrolled (a: acme, b+c: globex), each with its own wallet; waiting for them to come online")
        t = time.time()
        while time.time() - t < 90:
            ns = [requests.get(f"{base}/v1/nodes/{n}", headers=dash(u), timeout=30).json() for n, u in ((na, "acme"), (nb, "globex"), (nc, "globex"))]
            if all(n["online"] for n in ns):
                break
            time.sleep(2)
        result["online"] = all(n["online"] for n in ns)
        result["listening_ports"] = [listening(p.pid) for p in (pa, pb, pc)]
        log(f"online={result['online']}; listening sockets per agent: {result['listening_ports']} (none expected)")

        requests.post(f"{base}/v1/nodes/{na}/commands", json={"kind": "simulate_attack", "params": {"family": family, "flows": 50}},
                      headers=dash("acme"), timeout=30).raise_for_status()
        log(f"dashboard queued a signed simulate_attack ({family}) command for node a")
        t, status = time.time(), {}
        while time.time() - t < 240:
            status = {k: requests.get(f"{base}/v1/nodes/{n}", headers=dash(u), timeout=30).json()["status"]
                      for k, n, u in (("a", na, "acme"), ("b", nb, "globex"), ("c", nc, "globex"))}
            st = lambda k, f: status[k].get("stats", {}).get(f, 0)
            if st("a", "published") and st("b", "learned") and st("c", "learned"):
                break
            time.sleep(3)
        result["published"], result["peers_learned"] = st("a", "published"), [st("b", "learned"), st("c", "learned")]
        log(f"node a published={st('a', 'published')} (fees {status['a'].get('chain', {}).get('fees_stroops', 0) / 1e7:.4f} XLM); "
            f"peers learned: b={st('b', 'learned')} c={st('c', 'learned')}; model updates: {[st(k, 'model_updates') for k in 'abc']}; blocked: "
            f"{[status[k].get('blocked_count') for k in 'abc']}")
        t = time.time()
        while time.time() - t < 60:   # the backend mirrors the chain every few seconds
            mine = [x for x in requests.get(base + "/v1/threats", headers=dash("acme"), timeout=60).json()["threats"] if x["mine"]]
            theirs = [x for x in requests.get(base + "/v1/threats", headers=dash("globex"), timeout=60).json()["threats"] if not x["mine"]]
            if mine:
                break
            time.sleep(3)
        result["acme_sees_own_report"] = bool(mine)
        result["globex_sees_it_without_ownership"] = bool(theirs) and all("reporters" in x and not isinstance(x["reporters"], list) for x in theirs)
        log(f"dashboard: acme sees its report as its own={result['acme_sees_own_report']}; globex sees threats but not reporter addresses={result['globex_sees_it_without_ownership']}")

        if env.get("AGGREGATOR_STELLAR_SECRET"):
            t = time.time()   # wait until the dashboard sees a model submission on the chain (Privy signature + upload + confirmation)
            while time.time() - t < 180:
                fl = requests.get(base + "/v1/fl", headers=dash("globex"), timeout=60).json()
                if fl.get("submissions"):
                    break
                time.sleep(4)
            result["submissions_seen"] = len(fl.get("submissions", []))
            log(f"dashboard sees {result['submissions_seen']} model submission(s) for round {fl.get('round')}")
            r = subprocess.run([sys.executable, "aggregator.py"], cwd=ROOT, capture_output=True, text=True, timeout=240,
                               env={**env, "CLOUDILY_BACKEND": base, "AGGREGATOR_TOKEN": svc})
            result["aggregated"] = r.returncode == 0
            log("aggregator: " + (" | ".join(r.stdout.strip().splitlines()) or r.stderr.strip()[-300:]))
            if r.returncode == 0:
                pd, nd = start_agent("globex", "d")
                time.sleep(25)
                result["fresh_node_version"] = requests.get(f"{base}/v1/nodes/{nd}", headers=dash("globex"), timeout=30).json()["status"].get("model", {}).get("version")
                log(f"fresh node d synced the global model: model version {result['fresh_node_version']}")
        else:
            log("(skipping aggregator step: AGGREGATOR_STELLAR_SECRET not set)")
        audit = requests.get(base + "/v1/audit", headers=dash("globex"), timeout=30).json()
        result["audit_actions"] = sorted({a["action"] for a in audit})
        log(f"audit log (globex): {result['audit_actions']}")
    finally:
        for p in procs:
            p.terminate()
        for name in "abcd":
            f = work / f"{name}.log"
            if f.exists():
                warn = [l for l in f.read_text(errors="replace").splitlines() if "WARNING" in l or "Error" in l][-4:]
                if warn:
                    print(f"agent {name} log:", *warn, sep="\n   ")
    return result


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "demo":
        r = demo()
        print(r)
        ok = (r.get("online") and not any(r["listening_ports"]) and r.get("published") and all(r.get("peers_learned", [0]))
              and r.get("acme_sees_own_report") and ("aggregated" not in r or (r["aggregated"] and r.get("fresh_node_version"))))
        print("DEMO PASSED" if ok else "DEMO INCOMPLETE")
    elif cmd == "backend":
        load_env()
        subprocess.run([sys.executable, "-m", "uvicorn", "backend.app:app", "--port", "9000"], cwd=ROOT)
    else:
        print(__doc__)
