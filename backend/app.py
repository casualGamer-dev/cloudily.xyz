"""cloudily.xyz backend: tenants, node enrollment, telemetry ingest, config/commands, signing, artifact storage.

Run: uvicorn backend.app:app --port 9000      (see DEPLOYMENT.md)
Nodes only ever call this API outbound; the dashboard reads only from here.
"""
import asyncio
import base64
import hashlib
import json
import logging
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from stellar_sdk import Keypair

from backend import db, lifetime, limits, settings, wallets
from backend.db import Artifact, Audit, Command, EnrollToken, Event, Node, Tenant, User

log = logging.getLogger("backend")
H = lambda s: hashlib.sha256(s.encode()).hexdigest()

# status keys a node may report. Anything else (notably IP lists) is dropped on ingest.
STATUS_KEYS = {"version", "mode", "uptime_sec", "stats", "model", "chain", "cpu", "ram_percent",
               "blocked_count", "pending_count", "outbox_count", "agent_version", "capture", "control_mode", "kill", "rules", "l7", "update", "web"}


class State:
    platform: Keypair = None
    wallets = None
    chain_cache: Dict = {"threats": [], "fl": {}, "updated": 0}


state = State()


def _platform_key() -> Keypair:
    if settings.PLATFORM_SECRET:
        return Keypair.from_secret(settings.PLATFORM_SECRET)
    f = settings.STORAGE_DIR.parent / "platform.key"          # dev only: production requires PLATFORM_SIGNING_SECRET
    f.parent.mkdir(parents=True, exist_ok=True)
    if f.exists():
        return Keypair.from_secret(f.read_text().strip())
    kp = Keypair.random()
    f.write_text(kp.secret)
    return kp


def _mirror_once():
    from cloudboot.chain import Chain
    c = Chain(address=state.platform.public_key)
    try:
        c.rpc.load_account(c.address)
    except Exception:
        wallets.fund(c.address)
        raise
    threats = c.list(0, 200)
    rnd = c.get_round()
    cur = c.get_current_model()
    subs = c.get_submissions(rnd)
    state.chain_cache = {"threats": threats, "updated": time.time(),
                         "fl": {"round": rnd, "current_model": cur, "submissions": subs}}


async def mirror_loop():
    while True:
        try:
            await asyncio.to_thread(_mirror_once)
        except Exception as e:
            log.warning("chain mirror: %s", e)
        await asyncio.sleep(settings.MIRROR_SEC)


def cleanup_once(s: Session):
    now = time.time()
    s.execute(delete(Event).where(Event.ts < now - settings.EVENT_TTL_DAYS * 86400))
    s.execute(delete(EnrollToken).where(EnrollToken.expires < now - 86400))
    s.execute(delete(Command).where(Command.expires < now - 86400))
    rules.cleanup(s)
    cur = (state.chain_cache.get("fl") or {}).get("current_model")
    keep = cur["model_hash"] if cur else None        # nodes sync this on startup: never expire the live global model
    for a in s.scalars(select(Artifact).where(Artifact.created < now - settings.ARTIFACT_TTL_DAYS * 86400, Artifact.sha256 != keep)):
        (settings.STORAGE_DIR / a.sha256).unlink(missing_ok=True)
        s.delete(a)
    s.commit()


async def cleanup_loop():
    while True:
        await asyncio.sleep(3600)
        try:
            gen = db.session()
            cleanup_once(next(gen))
        except Exception as e:
            log.warning("cleanup: %s", e)


@asynccontextmanager
async def lifespan(app):
    settings.check_production()
    if db._Session is None:
        db.init()
    settings.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    state.platform = _platform_key()
    state.wallets = wallets.provider()
    tasks = [asyncio.create_task(cleanup_loop())] + ([asyncio.create_task(mirror_loop())] if settings.MIRROR else [])
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="cloudily.xyz backend", lifespan=lifespan)
limits.install(app)
app.add_middleware(CORSMiddleware, allow_origins=settings.DASHBOARD_ORIGINS, allow_methods=["*"], allow_headers=["*"])


# ---------------------------------------------------------------- auth
_jwks = None


def _verify_privy(token: str) -> str:
    import jwt
    global _jwks
    _jwks = _jwks or jwt.PyJWKClient(f"https://auth.privy.io/api/v1/apps/{settings.PRIVY_APP_ID}/jwks.json")
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(token, key, algorithms=["ES256"], audience=settings.PRIVY_APP_ID, issuer="privy.io")["sub"]
    except Exception:
        raise HTTPException(401, "invalid token")


def audit(s: Session, actor: str, action: str, tenant_id: str = None, node_id: str = None, **detail):
    s.add(Audit(actor=actor, action=action, tenant_id=tenant_id, node_id=node_id, detail=detail))


def user_ctx(request: Request, authorization: Optional[str] = Header(None), x_dev_user: Optional[str] = Header(None),
             s: Session = Depends(db.session)):
    uid = None
    if authorization and authorization.startswith("Bearer ") and settings.PRIVY_APP_ID:
        uid = _verify_privy(authorization[7:])
    elif settings.DEV_AUTH and x_dev_user:
        uid = "dev:" + x_dev_user
    if not uid:
        raise HTTPException(401, "login required")
    user = s.get(User, uid)
    if not user:                                   # first login creates the customer's tenant
        t = Tenant(name=uid)
        s.add(t); s.flush()
        user = User(id=uid, tenant_id=t.id)
        s.add(user); s.commit()
    if user.role == "viewer" and request.method not in ("GET", "HEAD"):   # one place for every write route
        raise HTTPException(403, "viewers are read-only")
    return user, s.get(Tenant, user.tenant_id)


def _node_from_key(key: str, s: Session) -> Node:
    n = s.scalar(select(Node).where(Node.key_hash == H(key)))
    if not n or n.revoked:
        raise HTTPException(401, "invalid node key")
    return n


def node_ctx(authorization: Optional[str] = Header(None), s: Session = Depends(db.session)) -> Node:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "node key required")
    n = _node_from_key(authorization[7:], s)
    n.last_seen = time.time()
    s.commit()
    return n


# ---------------------------------------------------------------- dashboard API
@app.get("/health")
def health():
    return {"status": "ok", "env": settings.ENV, "chain_mirror_age": int(time.time() - state.chain_cache["updated"]) if state.chain_cache["updated"] else None}


INSTALL_SH = (Path(__file__).resolve().parent.parent / "packaging" / "install.sh").read_text()   # the host installer for the static binary
DIST_FILES = {"cloudily-agent-x86_64", "cloudily-agent-aarch64", "SHA256SUMS", "SHA256SUMS.sig"}   # the only files /dl will ever serve


def _release_pem() -> str:
    """The release public key as PEM (ed25519 SubjectPublicKeyInfo = a fixed 12-byte prefix + the raw key), for `openssl pkeyutl -verify`."""
    der = bytes.fromhex("302a300506032b6570032100") + bytes.fromhex(settings.RELEASE_PUBKEY_HEX)
    return "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----"


@app.get("/install.sh", response_class=Response)
def install_sh():
    return Response(INSTALL_SH.replace("__BACKEND__", settings.PUBLIC_URL).replace("__DOWNLOAD__", settings.AGENT_DOWNLOAD_URL or settings.PUBLIC_URL + "/dl")
                    .replace("__RELEASE_PUBKEY__", _release_pem()),
                    media_type="text/x-shellscript")


@app.get("/dl/{name}")
def download(name: str):
    """The release binaries, their checksum list and its signature. Public (the binary is not a secret); a fixed list of names, no paths."""
    f = settings.AGENT_DIST_DIR / name
    if name not in DIST_FILES or not f.is_file():
        raise HTTPException(404)
    return FileResponse(f, media_type="application/octet-stream")


@app.get("/v1/me")
def me(ctx=Depends(user_ctx)):
    u, t = ctx
    return {"user": u.id, "role": u.role, "tenant": {"id": t.id, "name": t.name, "store_events": t.store_events, "sharing": t.sharing}}


class TenantPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=100)
    store_events: Optional[bool] = None
    sharing: Optional[bool] = None


@app.patch("/v1/tenant")
def patch_tenant(body: TenantPatch, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    if u.role != "owner":
        raise HTTPException(403, "only an owner can change tenant settings")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(t, k, v)
    audit(s, u.id, "tenant.update", t.id, **changes)
    s.add(t); s.commit()
    return {"tenant": {"id": t.id, "name": t.name, "store_events": t.store_events, "sharing": t.sharing}}


def _node_out(n: Node) -> dict:
    return {"id": n.id, "name": n.name, "address": n.address, "revoked": n.revoked, "created": n.created,
            "last_seen": n.last_seen, "online": bool(n.last_seen and time.time() - n.last_seen < 30),
            "status": n.status, "config": n.config}


def _own_node(node_id: str, t: Tenant, s: Session) -> Node:
    n = s.get(Node, node_id)
    if not n or n.tenant_id != t.id:                # tenant isolation: another tenant's node looks like it does not exist
        raise HTTPException(404, "no such node")
    return n


@app.post("/v1/enrollment-tokens")
def make_enroll_token(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    tok = "enr_" + secrets.token_urlsafe(24)
    s.add(EnrollToken(hash=H(tok), tenant_id=t.id, expires=time.time() + 86400))
    audit(s, u.id, "enroll_token.create", t.id)
    s.commit()
    return {"token": tok, "expires_in": 86400, "backend_url": settings.PUBLIC_URL}


@app.get("/v1/nodes")
def list_nodes(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    _, t = ctx
    return [_node_out(n) for n in s.scalars(select(Node).where(Node.tenant_id == t.id, Node.revoked == False).order_by(Node.created))]  # noqa: E712


@app.get("/v1/nodes/{node_id}")
def get_node(node_id: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    return _node_out(_own_node(node_id, ctx[1], s))


@app.get("/v1/wallets")
def wallet_balances(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    """XLM balance of every node wallet of this tenant (cached about a minute): node id -> balance."""
    _, t = ctx
    nodes = list(s.scalars(select(Node).where(Node.tenant_id == t.id, Node.revoked == False).limit(50)))  # noqa: E712
    with ThreadPoolExecutor(8) as ex:
        found = list(ex.map(lambda n: wallets.balance(n.address), nodes))
    return {n.id: {**b, "address": n.address} for n, b in zip(nodes, found)}


_last_topup: dict = {}


@app.post("/v1/nodes/{node_id}/wallet/fund")
def fund_wallet(node_id: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    """Testnet only: ask friendbot to fund this node's wallet. One try per node per minute."""
    u, t = ctx
    n = _own_node(node_id, t, s)
    if not settings.FUND_VIA_FRIENDBOT:
        raise HTTPException(403, "topping up is only available on the test network")
    if time.time() - _last_topup.get(n.id, 0) < 60:
        raise HTTPException(429, "wait a minute before trying again")
    _last_topup[n.id] = time.time()
    try:
        ok = wallets.fund(n.address)
    except Exception:
        ok = False
    audit(s, u.id, "wallet.fund", t.id, n.id, ok=ok)
    s.commit()
    if not ok:
        raise HTTPException(502, "the test network funding service did not accept it, try again later")
    return {**wallets.balance(n.address, ttl=0), "address": n.address}


class L7Patch(BaseModel):
    """Web-log detection thresholds. Unknown keys are refused; every number is a whole count."""
    model_config = {"extra": "forbid"}
    enabled: Optional[bool] = None
    scan_paths: Optional[int] = Field(None, ge=1, le=1000)       # different probe paths (/.env, /.git, ...) before a source is flagged
    bad_requests: Optional[int] = Field(None, ge=1, le=100000)   # 400/404 answers within a minute
    login_fails: Optional[int] = Field(None, ge=1, le=100000)    # 401/403 on login paths within a minute
    inject_hits: Optional[int] = Field(None, ge=1, le=1000)      # injection-style requests within a minute
    rate_per_10s: Optional[int] = Field(None, ge=1, le=1000000)  # requests in 10 seconds
    ssh_fails: Optional[int] = Field(None, ge=1, le=1000)         # failed SSH logins within 10 minutes (read from auth.log)
    ssh_fails_day: Optional[int] = Field(None, ge=1, le=10000)    # failed SSH logins within 24 hours (slow guessers)
    ssh_fails_week: Optional[int] = Field(None, ge=1, le=100000)  # failed SSH logins within 7 days (patient guessers)
    scan_ports: Optional[int] = Field(None, ge=1, le=100000)      # different destination ports from one source within a minute
    scan_silent: Optional[int] = Field(None, ge=1, le=100000)     # unanswered connection attempts from one source within a minute
    disabled: Optional[List[str]] = Field(None, max_length=len(settings.L7_RULES))   # rules switched off (names from settings.L7_RULES); everything else keeps working

    @field_validator("disabled")
    @classmethod
    def _known_rules(cls, v):
        if v is not None and (set(v) - set(settings.L7_RULES)):
            raise ValueError("unknown rule: " + ", ".join(sorted(set(v) - set(settings.L7_RULES))))
        return sorted(set(v)) if v is not None else v


class UpdatePatch(BaseModel):
    model_config = {"extra": "forbid"}
    mode: Optional[str] = Field(None, pattern="^(auto|manual|pinned)$")
    channel: Optional[str] = Field(None, pattern="^(stable|beta)$")


class ConfigPatch(BaseModel):
    mode: Optional[str] = Field(None, pattern="^(off|approve|auto)$")   # off = detect and log | approve = a person approves each rule | auto = enforce at once
    enforce: Optional[bool] = None                                       # legacy: true means mode auto
    min_confirmations: Optional[int] = Field(None, ge=1, le=20)
    min_severity: Optional[int] = Field(None, ge=0, le=100)
    block_ttl_sec: Optional[int] = Field(None, ge=60, le=604800)
    malicious_threshold: Optional[float] = Field(None, gt=0, lt=1)
    publish_min_hits: Optional[int] = Field(None, ge=1, le=100)
    block_min_hits: Optional[int] = Field(None, ge=1, le=100)           # flagged flows from one source, within hit_window_sec, before it is blocked
    hit_window_sec: Optional[int] = Field(None, ge=10, le=3600)
    l7: Optional[L7Patch] = None
    update: Optional[UpdatePatch] = None
    trust_ban_threshold: Optional[int] = Field(None, ge=-100, le=0)


@app.patch("/v1/nodes/{node_id}/config")
def patch_config(node_id: str, body: ConfigPatch, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    n = _own_node(node_id, t, s)
    changes = body.model_dump(exclude_none=True)
    if "l7" in changes:                             # merge: changing one threshold keeps the others
        changes["l7"] = {**settings.DEFAULT_NODE_CONFIG["l7"], **n.config.get("l7", {}), **changes["l7"]}
    if "update" in changes:
        changes["update"] = {**settings.DEFAULT_NODE_CONFIG["update"], **n.config.get("update", {}), **changes["update"]}
    if "mode" in changes:
        changes["enforce"] = changes["mode"] == "auto"
    elif "enforce" in changes:
        changes["mode"] = "auto" if changes["enforce"] else "off"
    if "mode" in changes:
        changes["mode_ts"] = time.time()          # raises the signed rule set's sequence number so nodes accept the change
    n.config = {**n.config, **changes}
    audit(s, u.id, "node.config", t.id, n.id, **changes)
    s.commit()
    return _node_out(n)


class CommandIn(BaseModel):
    kind: str = Field(pattern="^(simulate_attack|unblock|update|nginx_apply|nginx_remove)$")
    params: Dict = {}


def _sign_command(c: Command) -> str:
    msg = f"{c.id}:{c.node_id}:{c.kind}:{json.dumps(c.params, sort_keys=True, separators=(',', ':'))}:{int(c.expires)}"
    return state.platform.sign(msg.encode()).hex()


@app.post("/v1/nodes/{node_id}/commands")
def make_command(node_id: str, body: CommandIn, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    n = _own_node(node_id, t, s)
    p = body.params
    if body.kind == "update":
        releases.validate_update_command(s, p)
    elif body.kind.startswith("nginx_"):
        cdn.check_nginx_command(s, t.id, n, body.kind, p)
    elif body.kind == "unblock":
        if set(p) != {"ip"} or not isinstance(p["ip"], str) or len(p["ip"]) > 45:
            raise HTTPException(422, "unblock needs {ip}")
    else:
        if set(p) - {"family", "flows"} or not 1 <= int(p.get("flows", 5)) <= 50:
            raise HTTPException(422, "simulate_attack takes family?, flows 1-50")
    if body.kind == "unblock":
        rules.revoke_for_target(s, n, p["ip"], u.id)     # otherwise the next signed rule set would block it again
    c = Command(node_id=n.id, kind=body.kind, params=p, expires=time.time() + 600, signature="")
    s.add(c); s.flush()
    c.signature = _sign_command(c)
    audit(s, u.id, "command.create", t.id, n.id, kind=c.kind, id=c.id)
    s.commit()
    return {"id": c.id, "status": c.status}


@app.get("/v1/nodes/{node_id}/events")
def node_events(node_id: str, limit: int = 100, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    n = _own_node(node_id, ctx[1], s)
    rows = s.scalars(select(Event).where(Event.node_id == n.id).order_by(Event.ts.desc()).limit(min(limit, 500)))
    return [{"ts": e.ts, **e.data} for e in rows]


@app.delete("/v1/nodes/{node_id}")
def revoke_node(node_id: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    n = _own_node(node_id, t, s)
    n.revoked = True
    audit(s, u.id, "node.revoke", t.id, n.id)
    s.commit()
    return {"revoked": True}


@app.get("/v1/threats")
def threats(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    """Chain mirror. Reporter addresses are never returned: only a count and whether one of YOUR nodes reported."""
    _, t = ctx
    mine = set(s.scalars(select(Node.address).where(Node.tenant_id == t.id)))
    out = [{"indicator": r["indicator"], "severity": r["severity"], "attack_type": r["attack_type"], "first_seen": r["first_seen"],
            "reporters": len(r["reporters"]), "mine": any(a in mine for a in r["reporters"])} for r in state.chain_cache["threats"]]
    return {"updated": state.chain_cache["updated"], "threats": out}


@app.get("/v1/fl")
def federated(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    _, t = ctx
    mine = set(s.scalars(select(Node.address).where(Node.tenant_id == t.id)))
    fl = state.chain_cache["fl"] or {}
    cur = fl.get("current_model")
    return {"updated": state.chain_cache["updated"], "round": fl.get("round"),
            "current_model": cur and {"round": cur["round"], "hash": cur["model_hash"], "signed_by_admin": True},
            "submissions": [{"samples": x["sample_count"], "mine": x["contributor"] in mine} for x in fl.get("submissions", [])]}


@app.get("/v1/model-stats")
def model_stats(ctx=Depends(user_ctx)):
    """Benchmark report against the held-out CIC-DDoS2019 test set: confusion matrices, metrics, ROC/PR curves, per-family recall.
    Not computed here (needs a labelled test set this service does not have): published by `scripts/make_demo_report.py --publish-to`.
    Plug and play: this returns whatever the latest file on disk says, so re-running that script is the only thing that updates it."""
    f = settings.STORAGE_DIR.parent / "model_report.json"
    if not f.exists():
        return {"generated_at": None}
    return json.loads(f.read_text())


@app.get("/v1/audit")
def get_audit(limit: int = 100, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    _, t = ctx
    rows = s.scalars(select(Audit).where(Audit.tenant_id == t.id).order_by(Audit.id.desc()).limit(min(limit, 500)))
    return [{"ts": a.ts, "actor": a.actor, "action": a.action, "node_id": a.node_id, "detail": a.detail} for a in rows]


# ---------------------------------------------------------------- node API
class EnrollIn(BaseModel):
    token: str
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")


@app.post("/v1/enroll")
def enroll(body: EnrollIn, s: Session = Depends(db.session)):
    tok = s.get(EnrollToken, H(body.token))
    if not tok or tok.used or tok.expires < time.time():
        raise HTTPException(401, "invalid or expired enrollment token")
    tok.used = True                                  # one-time
    wallet_id, address = state.wallets.create()
    wallets.fund(address)
    key = "cb_" + secrets.token_urlsafe(32)
    n = Node(tenant_id=tok.tenant_id, name=body.name, key_hash=H(key), address=address, wallet_id=wallet_id,
             config=dict(settings.DEFAULT_NODE_CONFIG))
    s.add(n); s.flush()
    audit(s, "node:" + body.name, "node.enroll", tok.tenant_id, n.id, address=address)
    s.commit()
    return {"node_id": n.id, "api_key": key, "address": address, "backend_url": settings.PUBLIC_URL,
            "contract_id": settings.CONTRACT, "rpc_url": settings.RPC_URL, "testnet": settings.TESTNET,
            "platform_pubkey": state.platform.public_key}


class Telemetry(BaseModel):
    status: Dict = {}
    events: List[Dict] = Field(default=[], max_length=100)


@app.post("/v1/telemetry")
def telemetry(body: Telemetry, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    new = {k: v for k, v in body.status.items() if k in STATUS_KEYS}
    new["lifetime"] = lifetime.update(n.status, new)       # totals that survive agent restarts and updates (a node cannot set them itself)
    n.status = new
    t = s.get(Tenant, n.tenant_id)
    if t.store_events:                               # event history carries attacker IPs: only when the tenant turned it on
        now = time.time()
        for e in body.events:
            s.add(Event(node_id=n.id, ts=float(e.get("ts") or now), data={k: v for k, v in e.items() if k != "ts"}))
    s.commit()
    return {"ok": True}


@app.get("/v1/config")
def node_config(n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    t = s.get(Tenant, n.tenant_id)
    cmds = s.scalars(select(Command).where(Command.node_id == n.id, Command.status == "pending", Command.expires > time.time()))
    rs = rules.build_ruleset(n, s)
    return {"config": {**settings.DEFAULT_NODE_CONFIG, **n.config, "mode": rs["mode"], "enforce": rs["mode"] == "auto",
                       "share_threats": t.sharing, "share_events": t.store_events},
            "ruleset": rs,
            "commands": [{"id": c.id, "kind": c.kind, "params": c.params, "expires": int(c.expires), "signature": c.signature}
                         for c in cmds]}


@app.post("/v1/commands/{cid}/ack")
def ack(cid: str, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    c = s.get(Command, cid)
    if not c or c.node_id != n.id:
        raise HTTPException(404)
    c.status = "done"
    s.commit()
    return {"ok": True}


def _rate_limit(n: Node, s: Session):
    recent = s.scalar(select(func.count()).select_from(Audit).where(
        Audit.node_id == n.id, Audit.action.like("sign.%"), Audit.ts > time.time() - 60))
    if recent >= settings.SIGN_RATE_PER_MIN:
        raise HTTPException(429, "signing rate limit")


class SignTx(BaseModel):
    tx_xdr: str = Field(max_length=20000)


@app.post("/v1/sign")
def sign_tx(body: SignTx, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    _rate_limit(n, s)
    env = wallets.check_tx(body.tx_xdr, n.address)
    sig = state.wallets.sign(n.wallet_id, env.hash())
    audit(s, "node:" + n.name, "sign.tx", n.tenant_id, n.id, hash=env.hash().hex())
    s.commit()
    return {"signature": sig.hex()}


class SignMsg(BaseModel):
    message: str = Field(max_length=400)


@app.post("/v1/sign-message")
def sign_message(body: SignMsg, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    _rate_limit(n, s)
    msg = wallets.check_message(body.message.encode())
    # Privy raw_sign signs a 32-byte hash: every signer in the system signs sha256(message), verifiers check the same
    sig = state.wallets.sign(n.wallet_id, hashlib.sha256(msg).digest())
    audit(s, "node:" + n.name, "sign.message", n.tenant_id, n.id, hash=hashlib.sha256(msg).hexdigest())
    s.commit()
    return {"signature": sig.hex()}


# ---------------------------------------------------------------- artifact storage (reports, model files)
def _artifact_auth(authorization: Optional[str] = Header(None), s: Session = Depends(db.session)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401)
    tok = authorization[7:]
    if settings.AGGREGATOR_TOKEN and secrets.compare_digest(tok, settings.AGGREGATOR_TOKEN):
        return None                                  # aggregator service
    return _node_from_key(tok, s)


def _valid_sha(sha: str):
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise HTTPException(404)


@app.put("/v1/artifacts/{sha}")
async def put_artifact(sha: str, request: Request, who=Depends(_artifact_auth), s: Session = Depends(db.session)):
    _valid_sha(sha)
    body = await request.body()
    if len(body) > settings.MAX_ARTIFACT_BYTES:
        raise HTTPException(413, "too large")
    if hashlib.sha256(body).hexdigest() != sha:
        raise HTTPException(422, "sha256 mismatch")   # content-addressed: the name IS the hash, same as on chain
    (settings.STORAGE_DIR / sha).write_bytes(body)
    if not s.get(Artifact, sha):
        s.add(Artifact(sha256=sha, node_id=who.id if who else None, size=len(body)))
        s.commit()
    return {"url": f"{settings.PUBLIC_URL}/v1/artifacts/{sha}"}


@app.get("/v1/artifacts/{sha}")
def get_artifact(sha: str, who=Depends(_artifact_auth)):
    _valid_sha(sha)
    f = settings.STORAGE_DIR / sha
    if not f.exists():
        raise HTTPException(404)
    return Response(f.read_bytes(), media_type="application/octet-stream")


from backend import cdn, members, releases, rules  # noqa: E402  (after everything rules.py imports from this module is defined)

app.include_router(rules.router)
app.include_router(releases.router)
app.include_router(cdn.router)
app.include_router(members.router)
