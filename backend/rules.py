"""Firewall rules, node modes, the kill switch and the allowlist: the control plane a person uses in an emergency.

A node's desired firewall state is ONE signed document inside /v1/config (`ruleset`): mode, kill switch, allowlist and the ACTIVE rules.
The platform key signs `ruleset:<node_id>:<seq>:<canonical body>`; `seq` rises on every change, so an old document replayed by an attacker is
refused by the node. Pending, disabled and finished rules are simply absent from the document: the node removes what is not in it.

Rule states:  pending -> approve -> active   pending -> reject -> rejected
              active  -> disable -> disabled disabled -> enable -> active    active|disabled -> revoke -> revoked    (active -> expired by time)
Modes (per node):  off = detect and log only | approve = the agent proposes, a person approves | auto = enforce at once.
Rules a person creates in the dashboard are enforced in every mode (the person is the approval). The kill switch overrides everything.
"""
import ipaddress
import json
import time
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend import db, settings
from backend.app import _own_node, audit, node_ctx, state, user_ctx
from backend.db import Node, Rule, Tenant, TenantControl

router = APIRouter()
MODES = ("off", "approve", "auto")
RATE_MATCH = {"syn", "new", "udp", "icmp", "conn"}     # traffic classes a rate-limit rule can name
LIVE = ("pending", "active", "disabled")               # states that still occupy a (kind, target) slot


# ---------------------------------------------------------------- validation
def _network(text: str):
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise HTTPException(422, f"not an address or network: {text[:60]!r}")


def clean_target(kind: str, target: str) -> str:
    if kind == "block":
        n = _network(target)
        if n.version != 4:
            raise HTTPException(422, "only IPv4 addresses and networks for now")
        if n.prefixlen < 8:
            raise HTTPException(422, "refusing to block a network larger than /8")
        return str(n.network_address) if n.prefixlen == 32 else str(n)
    if kind == "ratelimit":
        if not target or len(target) > 40 or not all(c.isalnum() or c in "-_" for c in target):
            raise HTTPException(422, "rate-limit rules need a short name (letters, digits, - and _)")
        return target
    raise HTTPException(422, "kind must be block or ratelimit")


def clean_params(kind: str, params: dict) -> dict:
    if kind == "block":
        if params:
            raise HTTPException(422, "block rules take no params")
        return {}
    p = dict(params or {})
    if set(p) - {"match", "port", "rate", "burst", "max"}:
        raise HTTPException(422, "rate-limit params: match, port, rate, burst, max")
    if p.get("match") not in RATE_MATCH:
        raise HTTPException(422, f"match must be one of {sorted(RATE_MATCH)}")
    out = {"match": p["match"]}
    try:
        if "port" in p:
            if not 1 <= int(p["port"]) <= 65535:
                raise ValueError
            out["port"] = int(p["port"])
        if p["match"] == "conn":
            if not 1 <= int(p.get("max", 0)) <= 1_000_000:
                raise ValueError
            out["max"] = int(p["max"])
        else:
            if not 1 <= int(p.get("rate", 0)) <= 1_000_000:
                raise ValueError
            out["rate"] = int(p["rate"])
            out["burst"] = int(p.get("burst", out["rate"] * 2))
            if not 1 <= out["burst"] <= 10_000_000:
                raise ValueError
    except (ValueError, TypeError):
        raise HTTPException(422, "rate, burst, max and port must be whole numbers in range")
    return out


def clean_allowlist(items: List[str]) -> List[str]:
    if len(items) > 200:
        raise HTTPException(422, "at most 200 allowlist entries")
    return sorted({str(_network(i)) for i in items})


# ---------------------------------------------------------------- state
def control(s: Session, tenant_id: str) -> TenantControl:
    c = s.get(TenantControl, tenant_id)
    if not c:
        c = TenantControl(tenant_id=tenant_id, kill_switch=False, allowlist=[], updated=time.time())
        s.add(c); s.flush()
    return c


def effective_mode(n: Node, ctl: TenantControl) -> str:
    if ctl.kill_switch:
        return "off"
    mode = n.config.get("mode")
    if mode not in MODES:
        mode = "auto" if n.config.get("enforce") else "off"     # nodes configured before modes existed
    return mode


def housekeeping(s: Session, node_id: Optional[str] = None):
    """Time-based transitions: active rules past their expiry become expired; unanswered proposals lapse."""
    now = time.time()
    q = select(Rule).where(Rule.state.in_(("active", "pending")))
    if node_id:
        q = q.where(Rule.node_id == node_id)
    for r in s.scalars(q):
        if r.state == "active" and r.expires and r.expires <= now:
            r.state, r.updated = "expired", now
        elif r.state == "pending" and r.created < now - settings.PENDING_RULE_HOURS * 3600:
            r.state, r.updated = "expired", now


def is_allowlisted(target: str, allow: List[str]) -> bool:
    t = ipaddress.ip_network(target, strict=False)
    return any(t.version == (a := ipaddress.ip_network(x)).version and t.subnet_of(a) for x in allow)


def build_ruleset(n: Node, s: Session) -> dict:
    ctl = control(s, n.tenant_id)
    housekeeping(s, n.id)
    mode = effective_mode(n, ctl)
    all_rules = list(s.scalars(select(Rule).where(Rule.node_id == n.id)))
    active = [] if ctl.kill_switch else sorted((r for r in all_rules if r.state == "active"), key=lambda r: r.id)
    seq = int(max([ctl.updated, n.config.get("mode_ts", 0), *[r.updated for r in all_rules]]) * 1000)
    body = {"mode": mode, "kill": bool(ctl.kill_switch), "allow": list(ctl.allowlist or []),
            "rules": [{"id": r.id, "kind": r.kind, "target": r.target, "params": r.params or {}, "expires": int(r.expires or 0)} for r in active]}
    msg = f"ruleset:{n.id}:{seq}:{json.dumps(body, sort_keys=True, separators=(',', ':'))}"
    s.commit()
    return {"seq": seq, **body, "signature": state.platform.sign(msg.encode()).hex()}


def rule_out(r: Rule) -> dict:
    return {"id": r.id, "node_id": r.node_id, "kind": r.kind, "target": r.target, "params": r.params or {}, "source": r.source, "reason": r.reason,
            "state": r.state, "ttl_sec": r.ttl_sec, "expires": r.expires, "decided_by": r.decided_by, "created": r.created, "updated": r.updated}


def _own_rule(rid: str, t: Tenant, s: Session) -> Rule:
    r = s.get(Rule, rid)
    if not r or r.tenant_id != t.id:                # another tenant's rule looks like it does not exist
        raise HTTPException(404, "no such rule")
    return r


# ---------------------------------------------------------------- node side: the agent proposes and reports
class Proposal(BaseModel):
    kind: str = "block"
    target: str = Field(max_length=64)
    reason: str = Field("", max_length=200)
    source: str = Field("model", max_length=40)
    ttl_sec: Optional[int] = Field(None, ge=60, le=604800)


@router.post("/v1/rules")
def propose(body: Proposal, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    if body.kind != "block":
        raise HTTPException(422, "agents may only propose block rules")
    ctl = control(s, n.tenant_id)
    mode = effective_mode(n, ctl)
    target = clean_target("block", body.target)
    if mode == "off":
        return {"state": "ignored", "reason": "mode is off"}
    if is_allowlisted(target, ctl.allowlist or []):
        return {"state": "ignored", "reason": "allowlisted"}
    existing = s.scalar(select(Rule).where(Rule.node_id == n.id, Rule.kind == "block", Rule.target == target, Rule.state.in_(LIVE)))
    if existing:
        return {"id": existing.id, "state": existing.state}
    pending = len(list(s.scalars(select(Rule.id).where(Rule.node_id == n.id, Rule.state == "pending"))))
    if mode == "approve" and pending >= settings.MAX_PENDING_RULES:
        raise HTTPException(429, "too many pending proposals; approve or reject some")
    ttl = body.ttl_sec or int(n.config.get("block_ttl_sec", 3600))
    now = time.time()
    r = Rule(tenant_id=n.tenant_id, node_id=n.id, kind="block", target=target, params={}, source=body.source, reason=body.reason,
             state="active" if mode == "auto" else "pending", ttl_sec=ttl, expires=now + ttl if mode == "auto" else None, created=now, updated=now)
    s.add(r); s.flush()
    audit(s, "node:" + n.id, "rule.propose", n.tenant_id, n.id, rule=r.id, state=r.state, source=r.source)
    s.commit()
    return {"id": r.id, "state": r.state}


class Report(BaseModel):
    state: str = Field(pattern="^(expired|failed)$")


@router.post("/v1/rules/{rid}/report")
def report(rid: str, body: Report, n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    """The node tells us a rule ended on its side (its own timer ran out, or the kernel refused it)."""
    r = s.get(Rule, rid)
    if not r or r.node_id != n.id:
        raise HTTPException(404)
    if r.state in ("active", "pending"):
        r.state, r.updated = ("expired" if body.state == "expired" else "revoked"), time.time()
        if body.state == "failed":
            r.reason = (r.reason + " [node could not apply it]")[:200]
        s.commit()
    return {"ok": True}


# ---------------------------------------------------------------- dashboard side
@router.get("/v1/rules")
def list_rules(state_: Optional[str] = Query(None, alias="state"), node_id: Optional[str] = None, limit: int = 300, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    housekeeping(s)
    q = select(Rule).where(Rule.tenant_id == t.id)
    if state_:
        q = q.where(Rule.state == state_)
    if node_id:
        q = q.where(Rule.node_id == node_id)
    rows = list(s.scalars(q.order_by(Rule.updated.desc()).limit(min(limit, 1000))))
    s.commit()
    return [rule_out(r) for r in rows]


class NewRule(BaseModel):
    kind: str
    target: str = Field(max_length=64)
    params: Dict = {}
    reason: str = Field("", max_length=200)
    ttl_sec: Optional[int] = Field(None, ge=60, le=31536000)


@router.post("/v1/nodes/{node_id}/rules")
def create_rule(node_id: str, body: NewRule, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    n = _own_node(node_id, t, s)
    target = clean_target(body.kind, body.target)
    params = clean_params(body.kind, body.params)
    ctl = control(s, t.id)
    if body.kind == "block" and is_allowlisted(target, ctl.allowlist or []):
        raise HTTPException(409, "that address is on the allowlist; remove it there first")
    if s.scalar(select(Rule).where(Rule.node_id == n.id, Rule.kind == body.kind, Rule.target == target, Rule.state.in_(LIVE))):
        raise HTTPException(409, "a rule for that target already exists on this node")
    ttl = body.ttl_sec or (3600 if body.kind == "block" else 31536000)
    now = time.time()
    r = Rule(tenant_id=t.id, node_id=n.id, kind=body.kind, target=target, params=params, source="manual", reason=body.reason, state="active",
             ttl_sec=ttl, expires=now + ttl, decided_by=u.id, created=now, updated=now)
    s.add(r); s.flush()
    audit(s, u.id, "rule.create", t.id, n.id, rule=r.id, kind=r.kind, target=r.target)
    s.commit()
    return rule_out(r)


class Action(BaseModel):
    action: str = Field(pattern="^(approve|reject|disable|enable|revoke)$")


TRANSITIONS = {"approve": ("pending", "active"), "reject": ("pending", "rejected"), "disable": ("active", "disabled"),
               "enable": ("disabled", "active"), "revoke": (("active", "disabled"), "revoked")}


@router.post("/v1/rules/{rid}/action")
def rule_action(rid: str, body: Action, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    r = _own_rule(rid, t, s)
    housekeeping(s, r.node_id)
    frm, to = TRANSITIONS[body.action]
    if r.state not in ((frm,) if isinstance(frm, str) else frm):
        raise HTTPException(409, f"cannot {body.action} a rule that is {r.state}")
    now = time.time()
    if to == "active":
        if body.action == "enable" or body.action == "approve":
            ctl = control(s, t.id)
            if r.kind == "block" and is_allowlisted(r.target, ctl.allowlist or []):
                raise HTTPException(409, "that address is on the allowlist")
        r.expires = now + r.ttl_sec
    r.state, r.decided_by, r.updated = to, u.id, now
    audit(s, u.id, "rule." + body.action, t.id, r.node_id, rule=r.id, target=r.target)
    s.commit()
    return rule_out(r)


class RuleEdit(BaseModel):
    ttl_sec: Optional[int] = Field(None, ge=60, le=31536000)
    params: Optional[Dict] = None
    reason: Optional[str] = Field(None, max_length=200)


@router.patch("/v1/rules/{rid}")
def edit_rule(rid: str, body: RuleEdit, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    r = _own_rule(rid, t, s)
    if r.state not in LIVE:
        raise HTTPException(409, f"cannot edit a rule that is {r.state}")
    now = time.time()
    if body.params is not None:
        r.params = clean_params(r.kind, body.params)
    if body.ttl_sec is not None:
        r.ttl_sec = body.ttl_sec
        if r.state == "active":
            r.expires = now + body.ttl_sec
    if body.reason is not None:
        r.reason = body.reason
    r.updated = now
    audit(s, u.id, "rule.edit", t.id, r.node_id, rule=r.id, **body.model_dump(exclude_none=True))
    s.commit()
    return rule_out(r)


class ControlPatch(BaseModel):
    kill_switch: Optional[bool] = None
    allowlist: Optional[List[str]] = None


@router.get("/v1/tenant/control")
def get_control(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    c = control(s, ctx[1].id)
    s.commit()
    return {"kill_switch": c.kill_switch, "allowlist": c.allowlist or [], "updated": c.updated}


@router.put("/v1/tenant/control")
def put_control(body: ControlPatch, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    c = control(s, t.id)
    if body.allowlist is not None:
        c.allowlist = clean_allowlist(body.allowlist)
        audit(s, u.id, "allowlist.set", t.id, entries=len(c.allowlist))
    if body.kill_switch is not None and body.kill_switch != c.kill_switch:
        c.kill_switch = body.kill_switch
        audit(s, u.id, "kill_switch." + ("on" if c.kill_switch else "off"), t.id)
    c.updated = time.time()
    s.commit()
    return {"kill_switch": c.kill_switch, "allowlist": c.allowlist or [], "updated": c.updated}


def revoke_for_target(s: Session, n: Node, target: str, actor: str):
    """The dashboard's unblock: end every live block rule on this node for that address."""
    try:
        target = clean_target("block", target)
    except HTTPException:
        return
    now = time.time()
    for r in s.scalars(select(Rule).where(Rule.node_id == n.id, Rule.kind == "block", Rule.target == target, Rule.state.in_(LIVE))):
        r.state, r.decided_by, r.updated = "revoked", actor, now
        audit(s, actor, "rule.revoke", n.tenant_id, n.id, rule=r.id, target=r.target, via="unblock")


def cleanup(s: Session):
    """Called by the backend's hourly cleanup: finished rules do not live forever."""
    housekeeping(s)
    s.execute(delete(Rule).where(Rule.state.in_(("revoked", "rejected", "expired")), Rule.updated < time.time() - settings.RULE_RETENTION_DAYS * 86400))
    s.commit()
