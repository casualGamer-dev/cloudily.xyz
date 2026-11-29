"""Database models (SQLAlchemy 2.0). SQLite for dev/tests, Postgres in production (DATABASE_URL)."""
import secrets
import time
from typing import Optional

from sqlalchemy import JSON, BigInteger, Boolean, Float, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from backend import settings


def _id() -> str:
    return secrets.token_hex(8)


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    name: Mapped[str] = mapped_column(String, default="")
    store_events: Mapped[bool] = mapped_column(Boolean, default=False)   # keep event history (with attacker IPs)? off by default
    sharing: Mapped[bool] = mapped_column(Boolean, default=False)        # opt in to publish/learn threats across customers
    created: Mapped[float] = mapped_column(Float, default=time.time)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String, primary_key=True)             # Privy DID
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    role: Mapped[str] = mapped_column(String, default="owner", server_default="owner")   # owner | admin | viewer


class Invite(Base):
    """A pending invitation to join a tenant. Only the hash of the token is stored; single use, expires."""
    __tablename__ = "invites"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    role: Mapped[str] = mapped_column(String)
    created_by: Mapped[str] = mapped_column(String)
    expires: Mapped[float] = mapped_column(Float)
    created: Mapped[float] = mapped_column(Float, default=time.time)


class EnrollToken(Base):
    __tablename__ = "enroll_tokens"
    hash: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    expires: Mapped[float] = mapped_column(Float)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class Node(Base):
    __tablename__ = "nodes"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    key_hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    address: Mapped[str] = mapped_column(String)                          # Stellar G... (public, on-chain)
    wallet_id: Mapped[str] = mapped_column(String)                        # Privy wallet id (or "dev:<secret>" in dev)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[dict] = mapped_column(JSON, default=dict)              # counts and versions only, never IPs
    last_seen: Mapped[Optional[float]] = mapped_column(Float, nullable=True)  # timestamp only: we never store a node's IP
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created: Mapped[float] = mapped_column(Float, default=time.time)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"), index=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    data: Mapped[dict] = mapped_column(JSON)


class Command(Base):
    __tablename__ = "commands"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"), index=True)
    kind: Mapped[str] = mapped_column(String)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    expires: Mapped[float] = mapped_column(Float)
    signature: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="pending")        # pending | done
    created: Mapped[float] = mapped_column(Float, default=time.time)


class TenantControl(Base):
    """Emergency controls for a whole tenant: the kill switch and the addresses that must never be blocked."""
    __tablename__ = "tenant_control"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    kill_switch: Mapped[bool] = mapped_column(Boolean, default=False)
    allowlist: Mapped[list] = mapped_column(JSON, default=list)           # addresses / CIDRs never blocked
    updated: Mapped[float] = mapped_column(Float, default=time.time)


class Rule(Base):
    """A firewall rule on one node. Operational state the customer controls (list, approve, disable, revoke); kept while it lives plus a short retention."""
    __tablename__ = "rules"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"), index=True)
    kind: Mapped[str] = mapped_column(String)                             # block | ratelimit
    target: Mapped[str] = mapped_column(String)                           # address / CIDR for block, a name for ratelimit
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String, default="manual")         # model | log:<rule> | peer | manual | ...
    reason: Mapped[str] = mapped_column(String, default="")
    state: Mapped[str] = mapped_column(String, default="pending", index=True)   # pending | active | disabled | revoked | rejected | expired
    ttl_sec: Mapped[int] = mapped_column(Integer, default=3600)           # lifetime once active
    expires: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    created: Mapped[float] = mapped_column(Float, default=time.time)
    updated: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class Release(Base):
    """A signed agent release. The manifest text and its signature are stored exactly as the maintainer signed them (the agent verifies the same bytes)."""
    __tablename__ = "releases"
    version: Mapped[str] = mapped_column(String, primary_key=True)
    channel: Mapped[str] = mapped_column(String, index=True)               # stable | beta
    manifest: Mapped[str] = mapped_column(String)
    signature: Mapped[str] = mapped_column(String)
    rollout_percent: Mapped[int] = mapped_column(Integer, default=0)       # nodes whose bucket (0-99) is below this are offered it
    halted: Mapped[bool] = mapped_column(Boolean, default=False)           # a bad release: nobody is offered it any more
    notes: Mapped[str] = mapped_column(String, default="")
    created: Mapped[float] = mapped_column(Float, default=time.time)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    tenant_id: Mapped[Optional[str]] = mapped_column(String, index=True, nullable=True)
    node_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    actor: Mapped[str] = mapped_column(String)
    action: Mapped[str] = mapped_column(String, index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class Artifact(Base):
    __tablename__ = "artifacts"
    sha256: Mapped[str] = mapped_column(String, primary_key=True)
    node_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    size: Mapped[int] = mapped_column(Integer)
    created: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class CdnSite(Base):
    """A publisher's website in the browser-to-browser CDN: one public key per site (in the script tag), and the bytes saved so far."""
    __tablename__ = "cdn_sites"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    domain: Mapped[str] = mapped_column(String, unique=True, index=True)
    key: Mapped[str] = mapped_column(String, unique=True, index=True, default=lambda: secrets.token_urlsafe(12))
    origin_bytes: Mapped[int] = mapped_column(BigInteger, default=0)       # delivered by the publisher's own server (reported by visitors' browsers)
    peer_bytes: Mapped[int] = mapped_column(BigInteger, default=0)         # delivered by other visitors: the saving
    origin_files: Mapped[int] = mapped_column(BigInteger, default=0)
    peer_files: Mapped[int] = mapped_column(BigInteger, default=0)
    created: Mapped[float] = mapped_column(Float, default=time.time)


_Session = None


def init(url: str = None):
    global _Session
    url = url or settings.DB_URL
    kw = {}
    if url.startswith("sqlite"):
        kw["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            from sqlalchemy.pool import StaticPool
            kw["poolclass"] = StaticPool
        else:
            import pathlib
            pathlib.Path(url[len("sqlite:///"):]).parent.mkdir(parents=True, exist_ok=True)
    else:
        kw["pool_pre_ping"] = True
    engine = create_engine(url, **kw)
    if url.startswith("sqlite"):                                 # Postgres enforces foreign keys: make the dev and test database do the same
        from sqlalchemy import event
        event.listen(engine, "connect", lambda c, _: c.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(engine)
    from sqlalchemy import inspect, text   # no migrations yet: add the one column an older database lacks
    if "role" not in {c["name"] for c in inspect(engine).get_columns("users")}:
        with engine.begin() as c:
            c.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR NOT NULL DEFAULT 'owner'"))
    _Session = sessionmaker(engine, expire_on_commit=False)


def session():
    with _Session() as s:
        yield s
