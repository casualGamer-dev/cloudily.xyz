"""Browser-to-browser CDN (the Arc model): a publisher adds one script tag and hosts one tiny file; their visitors' browsers then share the site's static files
with each other, falling back to the publisher's own server. Nothing runs on the publisher's server and no node is involved.

- The publisher registers a domain in the dashboard and gets a site key, a script tag and the one-line service worker file.
- We index the site ourselves: fetch the home page, find same-site static files, hash them and sign the list (the manifest) with OUR key. The loader in the
  visitor's browser verifies that signature, so a peer can never change what a file hash means, and the publisher signs nothing.
- Signalling (a room per site) only passes WebRTC setup messages; file bytes never pass through us.
- Visitors report how many bytes came from the origin and how many from peers, which is the dashboard's "saved" figure.
"""
import base64
import hashlib
import ipaddress
import json
import mimetypes
import re
import socket
import threading
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from backend import db, settings
from backend.app import audit, user_ctx
from backend.db import CdnSite

router = APIRouter()
JS = Path(__file__).parent / "cdn_js"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SITES_PER_TENANT = 10
MIN_BYTES, MAX_FILES, MAX_FILE, PAGE_MAX, INDEX_SECONDS = 10_000, 20, 5_000_000, 1_000_000, 25   # a smaller file is not worth a peer round trip
MANIFEST_TTL = 600
ROOM_MAX = 8        # ponytail: a full mesh of 8 is 28 links; a tracker that hands each visitor a few neighbours is the upgrade for busy sites


# ---------------------------------------------------------------- signing key
_key_lock, _key = threading.Lock(), None


def signing_key() -> Ed25519PrivateKey:
    """The CDN manifest key, created on first use and kept next to the artifacts (the loader fetches the public half with each load)."""
    global _key
    with _key_lock:
        if _key is None:
            f = settings.STORAGE_DIR / "cdn-key.pem"
            if f.exists():
                _key = serialization.load_pem_private_key(f.read_bytes(), None)
            else:
                _key = Ed25519PrivateKey.generate()
                settings.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
                f.write_bytes(_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return _key


def pubkey_hex() -> str:
    return signing_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


# ---------------------------------------------------------------- indexing a publisher's site
def _public(host: str) -> bool:
    """Only addresses on the public internet: the indexer must never be pointed at this server's own network."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0]).is_global for i in infos)


def fetch(url: str, cap: int):
    """GET an https URL (public addresses only, redirects only within the same host, at most `cap` bytes). Returns (body, content_type) or None.
    ponytail: the address is checked, then requests resolves again; DNS rebinding could slip past. The response is only hashed, never returned, so the leak is a
    hash. Pin the resolved address to close it."""
    host = urlsplit(url).hostname
    for _ in range(3):
        u = urlsplit(url)
        if u.scheme != "https" or u.hostname != host or not _public(host):
            return None
        try:
            r = requests.get(url, timeout=8, stream=True, allow_redirects=False, headers={"User-Agent": "cloudily-cdn-indexer"})
            if r.status_code in (301, 302, 307, 308) and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            if r.status_code != 200:
                return None
            body = b""
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > cap:
                    return None
            return body, r.headers.get("content-type", "").split(";")[0].strip()
        except requests.RequestException:
            return None
    return None


class _Refs(HTMLParser):
    """The static files a page points at: images, scripts, stylesheets, media."""
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("img", "script", "source", "video", "audio") and a.get("src"):
            self.urls.append(a["src"])
        if tag == "video" and a.get("poster"):
            self.urls.append(a["poster"])
        if tag == "link" and a.get("href") and any(r in (a.get("rel") or "").lower() for r in ("stylesheet", "preload")):
            self.urls.append(a["href"])


def build_manifest(site: CdnSite):
    """{"files": {"/path?query": {sha256, size, type}}} for the site's home page, or None when the site cannot be reached."""
    base = f"https://{site.domain}/"
    page = fetch(base, PAGE_MAX)
    if page is None:
        return None
    refs = _Refs()
    refs.feed(page[0].decode("utf-8", "replace"))
    files, deadline = {}, time.time() + INDEX_SECONDS
    for ref in refs.urls:
        u = urlsplit(urljoin(base, ref))
        key = u.path + (f"?{u.query}" if u.query else "")
        if u.hostname != site.domain or u.scheme != "https" or key in files or len(files) >= MAX_FILES or time.time() > deadline:
            continue
        got = fetch(f"https://{site.domain}{key}", MAX_FILE)
        if got and len(got[0]) >= MIN_BYTES:
            files[key] = {"sha256": hashlib.sha256(got[0]).hexdigest(), "size": len(got[0]), "type": got[1] or mimetypes.guess_type(u.path)[0] or "application/octet-stream"}
    return {"files": files}


_cache: dict = {}          # site key -> (expires, {"manifest": text, "sig": base64})
_locks: dict = {}
_guard = threading.Lock()


def signed_manifest(site: CdnSite):
    with _guard:
        lock = _locks.setdefault(site.key, threading.Lock())
    with lock:                                   # one index run per site at a time: a burst of visitors must not start twenty
        hit = _cache.get(site.key)
        if hit and hit[0] > time.time():
            return hit[1]
        built = build_manifest(site)
        if built is None:
            return hit[1] if hit else None       # the site is down: keep serving the last good manifest
        text = json.dumps({"site": site.domain, "created": int(time.time()), **built}, sort_keys=True, separators=(",", ":"))
        out = {"manifest": text, "sig": base64.b64encode(signing_key().sign(text.encode())).decode()}
        _cache[site.key] = (time.time() + MANIFEST_TTL, out)
        return out


# ---------------------------------------------------------------- dashboard API (the publisher)
def view(site: CdnSite) -> dict:
    return {"id": site.id, "domain": site.domain, "key": site.key, "created": site.created,
            "origin_bytes": site.origin_bytes, "peer_bytes": site.peer_bytes, "origin_files": site.origin_files, "peer_files": site.peer_files,
            "snippet": f'<script async src="{settings.PUBLIC_URL}/cdn/w.js" data-site="{site.key}"></script>',
            "sw_file": f'importScripts("{settings.PUBLIC_URL}/cdn/sw.js");',
            "nginx": nginx_snippet(site)}


NGINX_SNIPPET = """\
# /etc/nginx/snippets/cloudily-cdn.conf, then add  include snippets/cloudily-cdn.conf;  inside the server block for {domain}
proxy_set_header Accept-Encoding "";          # sub_filter cannot rewrite a gzipped upstream response
sub_filter_types text/html;
sub_filter '</head>' '<script async src="{api}/cdn/w.js" data-site="{key}"></script></head>';
sub_filter_once on;

location = /cdn-sw.js {{
    default_type application/javascript;
    add_header Cache-Control "no-cache";
    return 200 'importScripts("{api}/cdn/sw.js");';
}}
"""


def nginx_snippet(site: CdnSite) -> str:
    """For sites served by nginx: adds the script tag to every HTML page and serves /cdn-sw.js itself, so the owner edits no page and hosts no file."""
    return NGINX_SNIPPET.format(domain=site.domain, api=settings.PUBLIC_URL, key=site.key)


def check_nginx_command(s: Session, tenant_id: str, node, kind: str, p: dict):
    """The dashboard's "install on nginx": only a site this tenant registered, only on a node whose agent reported nginx and the root helper."""
    if set(p) != {"key", "domain"}:
        raise HTTPException(422, f"{kind} needs {{key, domain}}")
    site = s.scalar(select(CdnSite).where(CdnSite.tenant_id == tenant_id, CdnSite.key == p["key"], CdnSite.domain == p["domain"]))
    if not site:
        raise HTTPException(404, "no such site")
    web = (node.status or {}).get("web") or {}
    if not web.get("installed") or not web.get("helper"):
        raise HTTPException(409, "this node reports no nginx, or its installer is too old to include the nginx helper (run the install command again)")
    if kind == "nginx_apply" and web.get("sub_filter") is False:
        raise HTTPException(409, "this nginx was built without sub_filter, which the Accelerator needs. Debian/Ubuntu: install nginx-full or nginx-extras instead of nginx-light, or use the two-step script tag")
    if kind == "nginx_apply" and p["domain"] not in web.get("sites", []):
        raise HTTPException(409, "this node's nginx does not list that domain as a server_name")


class SiteIn(BaseModel):
    domain: str = Field(max_length=253)


@router.post("/v1/cdn/sites")
def add_site(body: SiteIn, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    user, t = ctx
    d = re.sub(r"^https?://", "", body.domain.strip().lower()).split("/")[0]
    if not DOMAIN_RE.match(d):
        raise HTTPException(422, "enter the site's domain, like www.example.com")
    if s.scalar(select(func.count()).select_from(CdnSite).where(CdnSite.tenant_id == t.id)) >= SITES_PER_TENANT:
        raise HTTPException(429, "too many sites")
    if s.scalar(select(CdnSite).where(CdnSite.domain == d)):
        raise HTTPException(409, "this domain is already registered")
    site = CdnSite(tenant_id=t.id, domain=d)     # ponytail: ownership of the domain is not verified; the loader only runs on the domain's own pages, so the cost of a squatter is a wrong figure. Add a DNS TXT check before stats are paid for.
    s.add(site)
    audit(s, user.id, "cdn.site.add", tenant_id=t.id, domain=d)
    s.commit()
    return view(site)


@router.get("/v1/cdn/sites")
def list_sites(ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    _, t = ctx
    return [view(x) for x in s.scalars(select(CdnSite).where(CdnSite.tenant_id == t.id).order_by(CdnSite.created))]


@router.delete("/v1/cdn/sites/{site_id}")
def delete_site(site_id: str, ctx=Depends(user_ctx), s: Session = Depends(db.session)):
    user, t = ctx
    site = s.get(CdnSite, site_id)
    if not site or site.tenant_id != t.id:
        raise HTTPException(404)
    _cache.pop(site.key, None)
    s.delete(site)
    audit(s, user.id, "cdn.site.delete", tenant_id=t.id, domain=site.domain)
    s.commit()
    return {"ok": True}


# ---------------------------------------------------------------- public side (called from the publisher's visitors' browsers)
CORS = {"Access-Control-Allow-Origin": "*"}


def _site(s: Session, key: str):
    site = s.scalar(select(CdnSite).where(CdnSite.key == key))
    if not site:
        raise HTTPException(404)
    return site


def _js(request: Request, name: str, **subst):
    """The script, revalidated on every load (ETag, so usually a 304): a changed signing key or a fixed loader reaches visitors at once, not after a cache expires."""
    text = (JS / name).read_text()
    for k, v in subst.items():
        text = text.replace(k, v)
    etag = '"' + hashlib.sha256(text.encode()).hexdigest()[:16] + '"'
    headers = {"ETag": etag, "Cache-Control": "no-cache", **CORS}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(text, media_type="application/javascript", headers=headers)


@router.get("/cdn/w.js")
def loader(request: Request):
    return _js(request, "w.js", __CDN_PUBKEY__=pubkey_hex())


@router.get("/cdn/sw.js")
def service_worker(request: Request):
    return _js(request, "sw.js")


@router.get("/cdn/m/{key}")
def manifest(key: str, s: Session = Depends(db.session)):
    site = _site(s, key)
    out = signed_manifest(site)
    if out is None:
        raise HTTPException(502, "could not read the site")
    return Response(json.dumps(out), media_type="application/json", headers={"Cache-Control": "public, max-age=60", **CORS})


class Stat(BaseModel):
    origin_bytes: int = Field(0, ge=0, le=10**9)
    peer_bytes: int = Field(0, ge=0, le=10**9)
    origin_files: int = Field(0, ge=0, le=10**5)
    peer_files: int = Field(0, ge=0, le=10**5)


@router.post("/cdn/stat")
async def stat(request: Request, key: str, s: Session = Depends(db.session)):
    """Visitors report the bytes they got from the origin and from peers (navigator.sendBeacon, so a plain-text body)."""
    site = _site(s, key)
    try:
        st = Stat(**json.loads((await request.body())[:2000]))
    except (ValueError, TypeError):
        raise HTTPException(400, "bad report")
    s.execute(update(CdnSite).where(CdnSite.id == site.id).values(
        origin_bytes=CdnSite.origin_bytes + st.origin_bytes, peer_bytes=CdnSite.peer_bytes + st.peer_bytes,
        origin_files=CdnSite.origin_files + st.origin_files, peer_files=CdnSite.peer_files + st.peer_files))
    s.commit()
    return Response(status_code=204, headers=CORS)


# ---------------------------------------------------------------- signalling: one room per site, setup messages only
_rooms: dict = {}
_ids = iter(range(1, 10**12))


@router.websocket("/cdn/signal")
async def signal(ws: WebSocket, key: str = ""):
    with db._Session() as s:
        site = s.scalar(select(CdnSite).where(CdnSite.key == key))
    host = urlsplit(ws.headers.get("origin", "")).hostname
    if not site or host != site.domain:          # only the site's own pages may join its room
        await ws.close(code=1008)
        return
    await ws.accept()
    room = _rooms.setdefault(key, {})
    if len(room) >= ROOM_MAX:
        await ws.close(code=1013)
        return
    me = f"p{next(_ids)}"
    await ws.send_text(json.dumps({"t": "hello", "id": me, "peers": list(room)}))
    room[me] = ws
    try:
        while True:
            text = await ws.receive_text()
            if len(text) > 20_000:
                break
            m = json.loads(text)
            dst = room.get(m.get("to"))
            if dst:
                await dst.send_text(json.dumps({"t": "signal", "from": me, "data": m.get("data")}))
    except (WebSocketDisconnect, ValueError):
        pass
    finally:
        room.pop(me, None)
        for w in list(room.values()):
            try:
                await w.send_text(json.dumps({"t": "leave", "id": me}))
            except Exception:
                pass
