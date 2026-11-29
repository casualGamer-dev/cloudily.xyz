"""Agent releases: signed manifests, channels, staged rollout and a halt switch.

The release key (ed25519) signs each manifest OFFLINE; this backend never holds the private key. It verifies the signature on upload and refuses anything
that does not verify, and agents verify it again with the public key compiled into them, so even a compromised backend can only offer releases the
maintainer really signed. The backend decides WHO is offered a release (channel, rollout percentage by node bucket, halted), never WHAT is installed.

Publishing is for the maintainer only: an admin token (RELEASE_ADMIN_TOKEN), unset = publishing disabled. Customers never see it.
"""
import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from stellar_sdk import Keypair

from backend import db, settings
from backend.app import audit, node_ctx, user_ctx
from backend.db import Node, Release

router = APIRouter()
ARCHES = ("x86_64", "aarch64")
FILE_RE = re.compile(r"^cloudily-agent-(x86_64|aarch64)$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
CHANNELS = ("stable", "beta")


def vkey(v: str):
    return tuple(int(x) for x in v.split("."))


def bucket(node_id: str) -> int:
    """0-99, stable per node: a release at 10% reaches the same 10% of nodes every time it is checked."""
    return int(hashlib.sha256(node_id.encode()).hexdigest()[:8], 16) % 100


def _admin(authorization: Optional[str] = Header(None)):
    if not settings.RELEASE_ADMIN_TOKEN:
        raise HTTPException(503, "publishing is disabled on this backend")
    ok = authorization and authorization.startswith("Bearer ") and hmac.compare_digest(authorization[7:], settings.RELEASE_ADMIN_TOKEN)
    if not ok:
        raise HTTPException(401, "admin token required")


def verify_signature(manifest: str, signature_hex: str) -> bool:
    try:
        Keypair.from_raw_ed25519_public_key(bytes.fromhex(settings.RELEASE_PUBKEY_HEX)).verify(manifest.encode(), bytes.fromhex(signature_hex))
        return True
    except Exception:
        return False


def _dir(version: str):
    return (Path(settings.RELEASES_DIR) if settings.RELEASES_DIR else settings.AGENT_DIST_DIR / "releases") / version


def _out(r: Release) -> dict:
    return {"version": r.version, "channel": r.channel, "rollout_percent": r.rollout_percent, "halted": r.halted, "created": r.created, "notes": r.notes}


# ---------------------------------------------------------------- maintainer: publish, roll out, halt
@router.put("/v1/admin/releases/{version}/files/{name}", dependencies=[Depends(_admin)])
async def upload_file(version: str, name: str, request: Request, s: Session = Depends(db.session)):
    if not VERSION_RE.match(version) or not FILE_RE.match(name):
        raise HTTPException(422, "bad version or file name")
    if s.get(Release, version):
        raise HTTPException(409, "that version is published: its files cannot change (publish a new version)")
    body = await request.body()
    if not 1000 < len(body) <= 64 << 20:
        raise HTTPException(413, "binary size out of range")
    _dir(version).mkdir(parents=True, exist_ok=True)
    (_dir(version) / name).write_bytes(body)
    return {"sha256": hashlib.sha256(body).hexdigest(), "size": len(body)}


class NewRelease(BaseModel):
    manifest: str = Field(max_length=20000)
    signature: str = Field(max_length=200)
    rollout_percent: int = Field(0, ge=0, le=100)
    notes: str = Field("", max_length=500)


@router.post("/v1/admin/releases", dependencies=[Depends(_admin)])
def publish(body: NewRelease, s: Session = Depends(db.session)):
    if not verify_signature(body.manifest, body.signature):
        raise HTTPException(422, "the manifest signature does not verify against the release key")
    m = json.loads(body.manifest)
    version, channel = m.get("version", ""), m.get("channel", "")
    if not VERSION_RE.match(version) or channel not in CHANNELS:
        raise HTTPException(422, "manifest needs a version like 1.2.3 and channel stable or beta")
    if s.get(Release, version):
        raise HTTPException(409, "that version is already published (versions are immutable)")
    for arch, b in m.get("binaries", {}).items():
        f = _dir(version) / f"cloudily-agent-{arch}"
        if arch not in ARCHES or not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != b.get("sha256"):
            raise HTTPException(422, f"the uploaded {arch} binary is missing or does not match the manifest")
    s.add(Release(version=version, channel=channel, manifest=body.manifest, signature=body.signature, rollout_percent=body.rollout_percent, notes=body.notes))
    audit(s, "maintainer", "release.publish", None, None, version=version, channel=channel, rollout=body.rollout_percent)
    s.commit()
    return _out(s.get(Release, version))


class ReleasePatch(BaseModel):
    rollout_percent: Optional[int] = Field(None, ge=0, le=100)
    halted: Optional[bool] = None


@router.patch("/v1/admin/releases/{version}", dependencies=[Depends(_admin)])
def patch_release(version: str, body: ReleasePatch, s: Session = Depends(db.session)):
    r = s.get(Release, version)
    if not r:
        raise HTTPException(404)
    if body.rollout_percent is not None:
        r.rollout_percent = body.rollout_percent
    if body.halted is not None:
        r.halted = body.halted
    audit(s, "maintainer", "release.patch", None, None, version=version, **body.model_dump(exclude_none=True))
    s.commit()
    return _out(r)


# ---------------------------------------------------------------- public download of a release file (the binary is not a secret; the signature protects it)
@router.get("/dl/releases/{version}/{name}")
def download(version: str, name: str, s: Session = Depends(db.session)):
    f = _dir(version) / name if VERSION_RE.match(version) and FILE_RE.match(name) else None
    if not f or not f.is_file() or not s.get(Release, version):
        raise HTTPException(404)
    return FileResponse(f, media_type="application/octet-stream")


# ---------------------------------------------------------------- dashboard: what exists
@router.get("/v1/releases")
def list_releases(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    return sorted((_out(r) for r in s.scalars(select(Release))), key=lambda r: vkey(r["version"]), reverse=True)


# ---------------------------------------------------------------- node: what am I offered
def _offer(r: Release, arch: str, eligible: bool) -> dict:
    return {"version": r.version, "channel": r.channel, "manifest": r.manifest, "signature": r.signature, "eligible": eligible,
            "url": f"{settings.PUBLIC_URL}/dl/releases/{r.version}/cloudily-agent-{arch}"}


@router.get("/v1/releases/latest")
def latest(arch: str = "x86_64", n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    """The newest release on the node's channel that this node is INSIDE the rollout of. A new release at 5% must not hide the previous one (at 100%) from the
    other 95% of the fleet. If none covers this node, the newest one is returned with eligible false (so the caller can say what exists)."""
    if arch not in ARCHES:
        raise HTTPException(422, "unknown architecture")
    channel = (n.config.get("update") or {}).get("channel", "stable")
    rows = sorted((r for r in s.scalars(select(Release).where(Release.channel == channel, Release.halted.is_(False)))), key=lambda r: vkey(r.version), reverse=True)
    if not rows or arch not in json.loads(rows[0].manifest).get("binaries", {}):
        return {"none": True}
    mine = bucket(n.id)
    for r in rows:
        if arch in json.loads(r.manifest).get("binaries", {}) and mine < r.rollout_percent:
            return _offer(r, arch, True)
    return _offer(rows[0], arch, False)


@router.get("/v1/releases/{version}")
def one(version: str, arch: str = "x86_64", n: Node = Depends(node_ctx), s: Session = Depends(db.session)):
    """A specific release (for an administrator's 'update now'): rollout percentage does not apply, a halted release is refused."""
    r = s.get(Release, version) if VERSION_RE.match(version) else None
    if not r or r.halted or arch not in ARCHES or arch not in json.loads(r.manifest).get("binaries", {}):
        raise HTTPException(404, "no such release for this architecture")
    return _offer(r, arch, True)


def validate_update_command(s: Session, params: dict):
    v = params.get("version")
    r = s.get(Release, v) if isinstance(v, str) and VERSION_RE.match(v) else None
    if set(params) != {"version"} or not r:
        raise HTTPException(422, "update needs {version} of a published release")
    if r.halted:
        raise HTTPException(409, "that release is halted")
