"""cloudily.xyz agent: sensor + local model + local mitigation + Stellar chain peer, as ONE OUTBOUND-ONLY process.

It opens no listening port and serves nothing. It only calls out: our backend (telemetry, config, commands, artifact
storage, signing) and the Stellar RPC. Detect -> block locally -> upload report + publish hash on chain -> peers read
the chain, fetch the report from our storage, verify the hash, block, fine-tune.

  python -m cloudboot.agent enroll --token enr_...   (once: gets the node's wallet + API key from the dashboard token)
  python -m cloudboot.agent run
"""
import os as _os

# One math thread per process: OpenBLAS otherwise allocates buffers per CPU core, which exhausts memory on small devices
# (and when several agents share a machine). Must be set before numpy is imported.
for _k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    _os.environ.setdefault(_k, "1")

import argparse
import asyncio
import functools
import hashlib
import ipaddress
import json
import logging
import os
import random
import sys
import time
from collections import OrderedDict, defaultdict, deque
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

import numpy as np
import psutil
import requests
from stellar_sdk import Keypair

from cloudboot import chain as chain_mod
from cloudboot import sensor
from cloudboot.chain import Chain, RemoteSigner
from cloudboot.detector import Detector
from cloudboot.mlp import MLP
from cloudboot.learn import finetune
from threatshare.defense import LocalDefense

log = logging.getLogger("cloudboot")
AGENT_VERSION = "1.0"

HOME = Path(os.getenv("CLOUDBOOT_HOME", Path.home() / ".cloudboot"))
os.environ.setdefault("MITIGATIONS_PATH", str(HOME / "mitigations.log"))
SENSOR = os.getenv("SENSOR", "capture")              # capture (live packets) | replay (demo data) | off
POLL_SEC = float(os.getenv("POLL_SEC", "5"))
PUBLISH_DELAY = float(os.getenv("PUBLISH_DELAY_SEC", "1.5"))   # let a burst finish so the report carries all its flows
PUBLISH_RETRY_SEC = float(os.getenv("PUBLISH_RETRY_SEC", "30"))
TELEMETRY_SEC = float(os.getenv("TELEMETRY_SEC", "5"))
CONFIG_SEC = float(os.getenv("CONFIG_SEC", "10"))
PKT_COUNT_LIMIT = int(os.getenv("HEURISTIC_PKT_COUNT", "5000"))
MODEL_MAX_BYTES = 5_000_000

# ---------------------------------------------------------------- settings pushed from the backend (dashboard), defaults = dry-run
THRESHOLD, MIN_CONFIRMS, MIN_SEVERITY, BLOCK_TTL = 0.5, 2, 60, 3600
PUBLISH_MIN_HITS, TRUST_BAN_THRESHOLD = 2, -3
SHARE_THREATS = False        # opt-in: publish to / learn from other customers' reports
SHARE_EVENTS = False         # opt-in: send event history (with attacker IPs) to the dashboard

ATTACK_DDOS, DEFENSE_BLOCK = 1, 1


def _local_networks() -> list:
    """Never block ourselves: private ranges, public resolvers, and every address this machine has."""
    nets = [ipaddress.ip_network(x) for x in "0.0.0.0/8,224.0.0.0/3,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,192.0.2.0/24,"
                                              "8.8.8.8/32,8.8.4.4/32,1.1.1.1/32,1.0.0.1/32,9.9.9.9/32".split(",")]
    try:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                try:
                    nets.append(ipaddress.ip_network(a.address.split("%")[0]))
                except ValueError:
                    pass
    except Exception:
        pass
    return nets


ALLOWLIST = _local_networks()


@functools.lru_cache(maxsize=65536)
def allowed(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True  # never act on something we can't parse
    return any(a in n for n in ALLOWLIST)


# ---------------------------------------------------------------- enrollment record + backend client
def load_agent() -> dict:
    f = HOME / "agent.json"
    if not f.exists():
        sys.exit(f"not enrolled: run `python -m cloudboot.agent enroll --token <token from the dashboard>` first ({f} missing)")
    return json.loads(f.read_text())


def enroll(backend: str, token: str, name: str):
    r = requests.post(backend.rstrip("/") + "/v1/enroll", json={"token": token, "name": name}, timeout=120)
    r.raise_for_status()
    HOME.mkdir(parents=True, exist_ok=True)
    f = HOME / "agent.json"
    f.write_text(json.dumps({**r.json(), "name": name}))
    try:
        f.chmod(0o600)
    except OSError:
        pass
    print(f"enrolled as {name}; wallet {r.json()['address']}; saved {f}")


AGENT: dict = {}
http = requests.Session()


def api(method: str, path: str, **kw):
    r = http.request(method, AGENT["backend_url"] + path, timeout=kw.pop("timeout", 30),
                     headers={"Authorization": "Bearer " + AGENT["api_key"]}, **kw)
    r.raise_for_status()
    return r


def sign_tx(xdr: str) -> bytes:
    return bytes.fromhex(api("POST", "/v1/sign", json={"tx_xdr": xdr}).json()["signature"])


def sign_msg(message: bytes) -> bytes:
    return bytes.fromhex(api("POST", "/v1/sign-message", json={"message": message.decode()}).json()["signature"])


def _verify_model_update(current: dict, admin: Optional[str] = None) -> bool:
    """Verify the aggregator's signature on the current global model, and (when `admin` is given) that it was made by
    the contract's admin: a valid signature from some other key proves nothing. All signers sign sha256(message)."""
    try:
        if admin is not None and current["contributor"] != admin:
            return False
        message = f"{current['round']}:{current['model_hash']}:{current['model_uri']}".encode()
        Keypair.from_public_key(current["contributor"]).verify(hashlib.sha256(message).digest(), bytes.fromhex(current["signature"]))
        return True
    except Exception:
        return False


def _verify_command(c: dict) -> bool:
    try:
        msg = f"{c['id']}:{AGENT['node_id']}:{c['kind']}:{json.dumps(c['params'], sort_keys=True, separators=(',', ':'))}:{c['expires']}"
        Keypair.from_public_key(AGENT["platform_pubkey"]).verify(msg.encode(), bytes.fromhex(c["signature"]))
        return c["expires"] > time.time()
    except Exception:
        return False


def _fetch(uri: str, want_hex: str, limit: int) -> bytes:
    """Peer data is untrusted. It may only come from OUR backend's artifact store (host pinned), with no redirects,
    a size cap, and a sha256 that must match the digest on the chain."""
    u, b = urlparse(uri), urlparse(AGENT["backend_url"])
    if (u.scheme, u.netloc) != (b.scheme, b.netloc) or not u.path.startswith("/v1/artifacts/"):
        raise ValueError("uri is not on the platform artifact store")
    r = http.get(uri, timeout=10, allow_redirects=False, stream=True, headers={"Authorization": "Bearer " + AGENT["api_key"]})
    r.raise_for_status()
    body = r.raw.read(limit + 1, decode_content=True)
    if len(body) > limit:
        raise ValueError("payload too large")
    if hashlib.sha256(body).hexdigest() != want_hex:
        raise ValueError("hash mismatch")
    return body


def upload(data: bytes) -> str:
    """Store content-addressed bytes on the platform; returns the URL that goes on the chain next to the sha256."""
    sha = hashlib.sha256(data).hexdigest()
    return api("PUT", f"/v1/artifacts/{sha}", data=data, timeout=60).json()["url"]


# ---------------------------------------------------------------- state
detector: Optional[Detector] = None
replay = None
defense: Optional[LocalDefense] = None
recent: "OrderedDict[str, deque]" = OrderedDict()   # ip -> its latest flows (memory only)
benign_pool: deque = deque(maxlen=1500)             # local benign flows, used to guard fine-tuning (memory only, never shared)
learn_lock: Optional[asyncio.Lock] = None
chain: Optional[Chain] = None
events: deque = deque(maxlen=500)
outgoing: deque = deque(maxlen=200)                 # events waiting for the next telemetry push (only filled when SHARE_EVENTS)
hits: Dict[str, int] = defaultdict(int)
trust: Dict[str, int] = {}                          # reporter address -> score, from learn() accept/reject verdicts
outbox: Dict[str, dict] = {}                        # ip -> {digest, uri, score}: chain.report() calls pending retry
published: Dict[str, str] = {}
learned: Dict[str, dict] = {}
pending: Dict[str, dict] = {}
expiry: Dict[str, float] = {}
cursor = 0
submitted_round = -1
stats = {"flows": 0, "attacks": 0, "published": 0, "learned": 0, "skipped": 0, "model_updates": 0, "ignored": 0}
capture = None   # the live sensor.Capture, when SENSOR=capture
started = time.time()


def _load_json(name: str, default):
    f = HOME / name
    return json.loads(f.read_text()) if f.exists() else default


def save_trust():
    (HOME / "trust.json").write_text(json.dumps(trust))


def save_outbox():
    (HOME / "outbox.json").write_text(json.dumps(outbox))


def apply_config(c: dict):
    global THRESHOLD, MIN_CONFIRMS, MIN_SEVERITY, BLOCK_TTL, PUBLISH_MIN_HITS, TRUST_BAN_THRESHOLD, SHARE_THREATS, SHARE_EVENTS
    THRESHOLD = c.get("malicious_threshold", THRESHOLD)
    MIN_CONFIRMS = c.get("min_confirmations", MIN_CONFIRMS)
    MIN_SEVERITY = c.get("min_severity", MIN_SEVERITY)
    BLOCK_TTL = c.get("block_ttl_sec", BLOCK_TTL)
    PUBLISH_MIN_HITS = c.get("publish_min_hits", PUBLISH_MIN_HITS)
    TRUST_BAN_THRESHOLD = c.get("trust_ban_threshold", TRUST_BAN_THRESHOLD)
    SHARE_THREATS = bool(c.get("share_threats", False))
    SHARE_EVENTS = bool(c.get("share_events", False))
    if defense is not None and "enforce" in c:
        defense.enable_firewall = bool(c["enforce"]) and defense.platform in ("Windows", "Linux", "Darwin")


def mode() -> str:
    return "enforce" if defense and defense.enable_firewall else "dry-run"


async def emit(type_: str, **kw):
    ev = {"type": type_, "timestamp": time.time(), "ts": time.time(), **kw}
    events.append(ev)
    log.info("%s: %s", type_, kw.get("message", ""))   # local log only; what leaves the machine is governed by SHARE_EVENTS
    if SHARE_EVENTS:
        outgoing.append(ev)


# ---------------------------------------------------------------- detect + local mitigation + publish
def heuristic(f: Dict) -> float:
    """Safety net for extreme volumetric floods the model may miss. Packet COUNT only: rates are unusable because
    CIC flows can last microseconds (17% of benign flows exceed 10k pkts/s)."""
    pkts = float(f.get("Total Fwd Packets", 0)) + float(f.get("Total Backward Packets", 0))
    return 0.95 if pkts >= PKT_COUNT_LIMIT else 0.0


def block(ip: str, ctx: dict, ttl: int = None) -> bool:
    if allowed(ip):
        return False
    defense.apply_threat_indicators([ip], ctx)
    ok = ip in defense.active_rules
    if ok:
        expiry[ip] = time.time() + (ttl or BLOCK_TTL)
    return ok


async def handle_flow(ip: str, feats: Dict, model_score: float = None) -> Dict:
    """feats: named flow features (see ai/data_v2.FEATURES) for one flow from source `ip`.
    model_score: the detector's score if the caller already scored a whole batch."""
    stats["flows"] += 1
    if model_score is None:
        model_score = await asyncio.to_thread(detector.predict, feats)
    score = max(model_score, heuristic(feats))
    mal = score > THRESHOLD
    q = recent.setdefault(ip, deque(maxlen=30))
    q.append(feats)
    if len(recent) > 2000:
        recent.popitem(last=False)
    if not mal:
        benign_pool.append(detector.vector(feats))
        return {"malicious": False, "score": score}

    stats["attacks"] += 1
    hits[ip] += 1
    await emit("attack", src_ip=ip, score=round(score, 3), severity="high", message=f"attack from {ip}")
    if ip not in defense.active_rules and block(ip, {"attack_type": "ddos", "score": score, "agent_id": AGENT.get("name", "node")}):
        await emit("mitigation", src_ip=ip, mitigation="block_ip", mode=mode(), message=f"blocked {ip} locally ({mode()})")
    if (SHARE_THREATS and chain and hits[ip] >= PUBLISH_MIN_HITS and ip not in published
            and not allowed(ip) and ip not in learned):
        published[ip] = ""  # claim first so bursts don't double-publish
        asyncio.create_task(publish(ip, score))
    return {"malicious": True, "score": score}


def _clean(f: Dict) -> Dict[str, float]:
    return {k: float(v) for k, v in f.items() if k in detector.features and np.isfinite(float(v))}


async def publish(ip: str, score: float):
    await asyncio.sleep(PUBLISH_DELAY)  # batch window: one report per burst, with every flow of the burst attached
    samples = [_clean(f) for f in recent.get(ip, [])]
    family = next((f.get("family") for f in recent.get(ip, []) if f.get("family")), None)
    payload = {"src_ip": ip, "score": score, "reporter": AGENT.get("name", "node"), "family": family, "defense": "block",
               "ts": time.time(), "samples": samples}
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(body).digest()
    try:
        uri = await asyncio.to_thread(upload, body)   # the report lives on the platform; only its hash + URL go on-chain
    except Exception as e:
        published.pop(ip, None)
        await emit("system", message=f"report upload failed for {ip}: {e}")
        return
    asyncio.create_task(learn(samples, f"own detection of {ip}"))
    await try_publish(ip, score, digest, uri, len(samples))


async def try_publish(ip: str, score: float, digest: bytes, uri: str, n_samples: int = 0) -> bool:
    """One attempt to call chain.report(). On failure, queue (HOME/outbox.json) for publish_retry_loop
    instead of dropping it: a slow/unreachable network shouldn't lose a report that already happened."""
    try:
        tx = await asyncio.to_thread(chain.report, ip, ATTACK_DDOS, int(score * 100), DEFENSE_BLOCK, digest, uri)
        published[ip] = tx
        outbox.pop(ip, None)
        save_outbox()
        stats["published"] += 1
        suffix = f" ({n_samples} attack samples attached)" if n_samples else " (retried from queue)"
        await emit("chain_publish", src_ip=ip, tx=tx, fee_stroops=chain.fees_stroops,
                   message=f"published {ip} to Stellar{suffix}")
        return True
    except Exception as e:
        published.pop(ip, None)  # allow a fresh detection to re-trigger immediately too
        outbox[ip] = {"digest": digest.hex(), "uri": uri, "score": score}
        save_outbox()
        await emit("system", message=f"publish failed for {ip}, queued for retry: {e}")
        return False


async def publish_retry_loop():
    while True:
        await asyncio.sleep(PUBLISH_RETRY_SEC)
        if not chain or not SHARE_THREATS:
            continue
        for ip, o in list(outbox.items()):
            if ip in published:  # a later successful attempt already cleared it
                outbox.pop(ip, None)
                continue
            await try_publish(ip, o["score"], bytes.fromhex(o["digest"]), o["uri"])


def fetch_payload(uri: str, want_hex: str) -> List[Dict[str, float]]:
    out = []
    for f in json.loads(_fetch(uri, want_hex, 1_000_000)).get("samples", [])[:50]:
        try:
            out.append(_clean(f))
        except (TypeError, ValueError):
            continue
    return out


def fetch_model(uri: str, want_hex: str) -> MLP:
    """Download model weights, hash-checked. The format is raw floats with a fixed layout: nothing in it can execute."""
    return MLP.from_bytes(_fetch(uri, want_hex, MODEL_MAX_BYTES))


def _sync_global_model():
    """Adopt the admin-signed global model, if there is one. Blocking: call via to_thread."""
    current = chain.get_current_model()
    if not current:
        return
    if not _verify_model_update(current, chain.get_admin()):
        log.warning("global model not signed by the contract admin, skipping sync")
        return
    net = fetch_model(current["model_uri"], current["model_hash"])
    with detector.lock:
        detector.net = net
    (HOME / "model.bin").write_bytes(net.to_bytes())
    detector.version = current["round"] + 1
    log.info("synced global model round %s from chain", current["round"])


def _submit_model(r: dict):
    """Blocking (chain round-trips): publish our model once per FL round, not once per fine-tune."""
    global submitted_round
    rnd = chain.get_round()
    if rnd == submitted_round:
        return
    data = detector.net.to_bytes()
    uri = upload(data)
    chain.submit_model_update(rnd, hashlib.sha256(data).digest(), uri, r["samples"])
    submitted_round = rnd
    log.info("submitted model to chain for round %s", rnd)


_anchor = None


def anchor_attacks() -> np.ndarray:
    """Known attacks of every family (shipped reference data); fine-tuning must not forget them."""
    global _anchor
    if _anchor is None:
        _anchor = np.array([detector.vector(f) for fam in replay.families() for f in replay.flows(True, 10, fam)])
    return _anchor


async def learn(samples: List[Dict], source: str, reporter: Optional[str] = None):
    """Fine-tune on attack samples, guarded against false positives; rolls back if it hurts.

    When `reporter` is set, feed the accept/reject verdict back into their trust score: this is the
    only signal we have on whether a peer's shared samples were actually good, so it's what reputation
    is built from (no ground truth is invented).
    """
    samples = [s for s in samples if s]
    if not samples:
        return
    A = np.array([detector.vector(f) for f in samples])
    pool = list(benign_pool)
    if len(pool) < 800:  # cold start: top up with reference benign flows until the node has seen enough of its own
        pool += [detector.vector(f) for f in replay.flows(False, 800 - len(pool))]
    async with learn_lock:
        r = await asyncio.to_thread(finetune, detector, A, np.array(pool), HOME / "model.bin", anchor_attacks())
    if r["accepted"]:
        stats["model_updates"] += 1
        b, a = r["before"], r["after"]
        await emit("model_update", version=r["version"], before=b, after=a, samples=r["samples"],
                   message=f"model v{r['version']} learned from {source}: attack recall {b['attack_recall']:.0%} -> "
                           f"{a['attack_recall']:.0%}, false positives {b['benign_fpr']:.1%} -> {a['benign_fpr']:.1%}")
        if reporter:
            trust[reporter] = trust.get(reporter, 0) + 1
            save_trust()
        if chain is not None and SHARE_THREATS:
            try:
                await asyncio.to_thread(_submit_model, r)
            except Exception as e:
                log.warning("failed to submit model update to chain: %s", e)
    elif r["reason"] not in ("no improvement", "not enough data"):
        await emit("model_update", rejected=True, message=f"model update from {source} rejected: {r['reason']}")
        if reporter:
            trust[reporter] = trust.get(reporter, 0) - 1
            save_trust()


async def learn_from_peer(t: dict):
    try:
        samples = await asyncio.to_thread(fetch_payload, t["payload_uri"], t["payload_hash"])
    except Exception as e:
        await emit("system", message=f"could not verify/fetch payload for {t['indicator']}: {e}")
        return
    await learn(samples, f"peer report on {t['indicator']}", reporter=t["first_reporter"])


# ---------------------------------------------------------------- learn from peers
async def apply_peer(t: dict):
    ip = t["indicator"]
    n = sum(1 for a in t["reporters"] if trust.get(a, 0) > TRUST_BAN_THRESHOLD)  # banned reporters don't confirm
    if ip in learned or ip in defense.active_rules:
        return
    if t["severity"] < MIN_SEVERITY or allowed(ip):
        stats["skipped"] += 1
        return
    if n < MIN_CONFIRMS:
        pending[ip] = t
        return
    pending.pop(ip, None)
    if block(ip, {"attack_type": "ddos", "score": t["severity"] / 100, "agent_id": "chain"}):
        learned[ip] = t
        stats["learned"] += 1
        await emit("peer_threat", src_ip=ip, reporters=n, severity=t["severity"],
                   message=f"learned {ip} from chain ({n} peer report(s)), blocked ({mode()})")
        asyncio.create_task(learn_from_peer(t))


async def subscriber():
    global cursor
    while True:
        try:
            if SHARE_THREATS:
                total = await asyncio.to_thread(chain.count)
                if total > cursor:
                    for t in await asyncio.to_thread(chain.list, cursor, 50):
                        if chain.address in t["reporters"] and len(t["reporters"]) == 1:
                            continue  # our own report
                        await apply_peer(t)
                    cursor = min(total, cursor + 50)
                if pending:  # confirmations arrive on existing records
                    for t in await asyncio.to_thread(chain.list, 0, 200):
                        if t["indicator"] in pending:
                            await apply_peer(t)
        except Exception as e:
            log.warning("subscriber: %s", e)
        await asyncio.sleep(POLL_SEC)


async def reaper():
    while True:
        now = time.time()
        for ip in [i for i, t in expiry.items() if t <= now]:
            defense.revoke_rule(ip)
            expiry.pop(ip, None)
            learned.pop(ip, None)
            await emit("mitigation", src_ip=ip, mitigation="unblock", message=f"block on {ip} expired")
        await asyncio.sleep(5)


async def sensor_loop():
    if SENSOR == "replay":  # background benign traffic from real CIC flows
        while True:
            await handle_flow(sensor.random_ip(False), replay.flows(False)[0])
            await asyncio.sleep(1)
    elif SENSOR == "capture":
        global capture
        capture = sensor.Capture(os.getenv("CAPTURE_IFACE"))
        capture.start()
        while True:
            batch = capture.drain(256)
            if not batch:
                await asyncio.sleep(0.1)
                continue
            # flows from this machine, the LAN and public resolvers (incl. the agent's own backend traffic) are never acted on:
            # skip them before scoring so they cost no CPU and raise no alerts
            todo = [(ip, f) for ip, f in batch if not allowed(ip)]
            stats["ignored"] += len(batch) - len(todo)
            if todo:   # one batched forward pass for the whole drain instead of a thread hop and a forward pass per flow
                scores = await asyncio.to_thread(detector.score, np.array([detector.vector(f) for _, f in todo]))
                for (ip, f), sc in zip(todo, scores):
                    await handle_flow(ip, f, float(sc))
            await asyncio.sleep(0)


# ---------------------------------------------------------------- talking to the platform (all outbound)
def status_dict() -> dict:
    """Counts and versions only. Never IPs: the backend drops anything else anyway."""
    m = psutil.virtual_memory()
    return {"agent_version": AGENT_VERSION, "mode": mode(), "uptime_sec": int(time.time() - started), "stats": stats,
            "model": {"version": detector.version, "updates": stats["model_updates"]},
            "chain": {"connected": bool(chain), "cursor": cursor, "tx_count": chain.tx_count if chain else 0,
                      "fees_stroops": chain.fees_stroops if chain else 0},
            "cpu": psutil.cpu_percent(interval=None), "ram_percent": m.percent,
            "blocked_count": len(defense.active_rules), "pending_count": len(pending), "outbox_count": len(outbox),
            **({"capture": capture.stats()} if capture else {})}


async def telemetry_loop():
    while True:
        batch = [outgoing.popleft() for _ in range(len(outgoing))]
        try:
            await asyncio.to_thread(api, "POST", "/v1/telemetry", json={"status": status_dict(), "events": batch})
        except Exception as e:
            log.warning("telemetry: %s", e)
            outgoing.extendleft(reversed(batch))
        await asyncio.sleep(TELEMETRY_SEC)


async def run_command(c: dict):
    k, p = c["kind"], c["params"]
    if k == "unblock":
        defense.revoke_rule(p["ip"])
        expiry.pop(p["ip"], None)
        learned.pop(p["ip"], None)
        await emit("mitigation", src_ip=p["ip"], mitigation="unblock", message=f"unblocked {p['ip']} (dashboard)")
    elif k == "simulate_attack":
        fam = p.get("family") or random.choice(replay.families())
        if fam in replay.families():
            for _ in range(100):   # a test attacker the chain/this node does not already know, or nothing would be published
                ip = sensor.random_ip(True)
                if ip not in learned and ip not in pending and ip not in published and ip not in defense.active_rules:
                    break
            for f in replay.flows(True, max(1, min(int(p.get("flows", 5)), 50)), fam):
                await handle_flow(ip, f)


async def config_loop():
    while True:
        try:
            r = (await asyncio.to_thread(api, "GET", "/v1/config")).json()
            apply_config(r["config"])
            for c in r["commands"]:
                if _verify_command(c):   # signed by the platform key we pinned at enrollment, not expired
                    await run_command(c)
                await asyncio.to_thread(api, "POST", f"/v1/commands/{c['id']}/ack")
        except Exception as e:
            log.warning("config: %s", e)
        await asyncio.sleep(CONFIG_SEC)


async def main():
    global AGENT, detector, replay, defense, chain, learn_lock, trust, outbox
    AGENT = load_agent()
    HOME.mkdir(parents=True, exist_ok=True)
    chain_mod.CONTRACT_ID, chain_mod.RPC_URL = AGENT["contract_id"], AGENT["rpc_url"]
    detector = Detector()
    if (HOME / "model.bin").exists():  # keep what this node has learned across restarts
        detector.net = MLP.from_bytes((HOME / "model.bin").read_bytes())
    replay = sensor.Replay()
    learn_lock = asyncio.Lock()
    defense = LocalDefense(enable_firewall=False)   # dry-run until the dashboard says enforce
    trust, outbox = _load_json("trust.json", {}), _load_json("outbox.json", {})
    try:
        apply_config((await asyncio.to_thread(api, "GET", "/v1/config")).json()["config"])
    except Exception as e:
        log.warning("could not fetch config, using safe defaults: %s", e)
    chain = Chain(address=AGENT["address"], signer=RemoteSigner(AGENT["address"], sign_tx, sign_msg))
    if SHARE_THREATS:
        try:
            await asyncio.to_thread(_sync_global_model)
        except Exception as e:
            log.warning("could not sync global model from chain: %s", e)
    await emit("system", message=f"agent {AGENT['name']} online as {AGENT['address']} ({mode()})")
    tasks = [asyncio.create_task(t()) for t in (subscriber, reaper, sensor_loop, publish_retry_loop, telemetry_loop, config_loop)]
    await asyncio.gather(*tasks)


def cli():
    ap = argparse.ArgumentParser(prog="cloudboot.agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--token", required=True)
    e.add_argument("--backend", default=os.getenv("CLOUDILY_BACKEND", "https://api.cloudily.xyz"))
    e.add_argument("--name", default=os.uname().nodename if hasattr(os, "uname") else os.getenv("COMPUTERNAME", "node"))
    sub.add_parser("run")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    if a.cmd == "enroll":
        enroll(a.backend, a.token, a.name)
    else:
        if not (HOME / "agent.json").exists() and os.getenv("CLOUDILY_TOKEN"):   # container/installer path: one token, nothing else
            enroll(os.getenv("CLOUDILY_BACKEND", "https://api.cloudily.xyz"), os.environ["CLOUDILY_TOKEN"],
                   os.getenv("NODE_NAME") or (os.uname().nodename if hasattr(os, "uname") else "node"))
        try:
            asyncio.run(main())
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    cli()
