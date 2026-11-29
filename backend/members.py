"""Team members and invitations. Roles: owner > admin > viewer (viewers are read-only, enforced in user_ctx).
Owners manage members and roles; admins can invite up to their own role. An invite is single use, expires, and only its hash is stored."""
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from backend import db
from backend.app import H, audit, user_ctx
from backend.db import Invite, Node, Tenant, User

router = APIRouter()
RANK = {"viewer": 0, "admin": 1, "owner": 2}
INVITE_TTL, MAX_SEATS = 7 * 86400, 20          # members plus pending invites per tenant


class RoleIn(BaseModel):
    role: str

    def checked(self) -> str:
        if self.role not in RANK:
            raise HTTPException(422, "role must be owner, admin or viewer")
        return self.role


def _need(u: User, role: str):
    if RANK[u.role] < RANK[role]:
        raise HTTPException(403, f"needs the {role} role")


def _owners(s: Session, tid: str) -> int:
    return s.scalar(select(func.count()).select_from(User).where(User.tenant_id == tid, User.role == "owner"))


@router.get("/v1/members")
def members(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    _, t = ctx
    return [{"id": m.id, "role": m.role} for m in s.scalars(select(User).where(User.tenant_id == t.id).order_by(User.role, User.id))]


@router.patch("/v1/members/{uid}")
def set_role(uid: str, body: RoleIn, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    _need(u, "owner")
    m = s.get(User, uid)
    if not m or m.tenant_id != t.id:
        raise HTTPException(404, "no such member")
    if m.role == "owner" and body.checked() != "owner" and _owners(s, t.id) < 2:
        raise HTTPException(409, "a tenant needs at least one owner")
    audit(s, u.id, "member.role", t.id, member=uid, old=m.role, new=body.checked())
    m.role = body.role
    s.commit()
    return {"id": m.id, "role": m.role}


@router.delete("/v1/members/{uid}")
def remove_member(uid: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    _need(u, "owner")
    m = s.get(User, uid)
    if not m or m.tenant_id != t.id:
        raise HTTPException(404, "no such member")
    if m.role == "owner" and _owners(s, t.id) < 2:
        raise HTTPException(409, "a tenant needs at least one owner")
    audit(s, u.id, "member.remove", t.id, member=uid)
    s.delete(m)                                                 # their next login starts a fresh tenant of their own
    s.commit()
    return {"ok": True}


@router.post("/v1/invites")
def invite(body: RoleIn, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    _need(u, "admin")
    if RANK[body.checked()] > RANK[u.role]:
        raise HTTPException(403, "you cannot invite someone to a higher role than your own")
    now = time.time()
    s.execute(delete(Invite).where(Invite.expires < now))
    seats = s.scalar(select(func.count()).select_from(User).where(User.tenant_id == t.id)) + \
        s.scalar(select(func.count()).select_from(Invite).where(Invite.tenant_id == t.id))
    if seats >= MAX_SEATS:
        raise HTTPException(409, f"at most {MAX_SEATS} members and pending invites")
    tok = "inv_" + secrets.token_urlsafe(24)
    inv = Invite(hash=H(tok), tenant_id=t.id, role=body.role, created_by=u.id, expires=now + INVITE_TTL)
    s.add(inv)
    audit(s, u.id, "invite.create", t.id, role=body.role, invite=inv.id)
    s.commit()
    return {"id": inv.id, "token": tok, "role": body.role, "expires_in": INVITE_TTL}


@router.get("/v1/invites")
def invites(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    _need(u, "admin")
    return [{"id": i.id, "role": i.role, "created_by": i.created_by, "expires": i.expires}
            for i in s.scalars(select(Invite).where(Invite.tenant_id == t.id, Invite.expires > time.time()).order_by(Invite.created))]


@router.delete("/v1/invites/{iid}")
def revoke_invite(iid: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, t = ctx
    _need(u, "admin")
    i = s.get(Invite, iid)
    if not i or i.tenant_id != t.id:
        raise HTTPException(404, "no such invite")
    audit(s, u.id, "invite.revoke", t.id, invite=iid)
    s.delete(i)
    s.commit()
    return {"ok": True}


class Accept(BaseModel):
    token: str


@router.post("/v1/invites/accept")
def accept(body: Accept, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    u, old = ctx
    inv = s.scalar(select(Invite).where(Invite.hash == H(body.token)))
    if not inv or inv.expires < time.time():
        raise HTTPException(404, "this invitation is invalid or has expired")
    if inv.tenant_id == old.id:
        raise HTTPException(409, "you are already in this team")
    if s.scalar(select(func.count()).select_from(Node).where(Node.tenant_id == old.id)):
        raise HTTPException(409, "your current account already has nodes; remove them before joining another team")
    alone = s.scalar(select(func.count()).select_from(User).where(User.tenant_id == old.id)) == 1
    new_tenant, role = inv.tenant_id, inv.role
    u.tenant_id, u.role = new_tenant, role
    audit(s, u.id, "invite.accept", new_tenant, role=role, invite=inv.id)
    s.delete(inv)
    s.flush()
    if alone:                                                   # the empty tenant this login created on the way in: drop it if nothing of value hangs off it
        tables = [t for t in db.Base.metadata.sorted_tables if "tenant_id" in t.c and t.name not in ("users", "tenants")]
        junk = {"enroll_tokens", "tenant_control", "invites"}
        if not any(s.scalar(select(func.count()).select_from(t).where(t.c.tenant_id == old.id)) for t in tables if t.name not in junk):
            for t in tables:
                s.execute(delete(t).where(t.c.tenant_id == old.id))
            s.execute(delete(Tenant).where(Tenant.id == old.id))
    s.commit()
    return {"tenant": new_tenant, "role": role}
