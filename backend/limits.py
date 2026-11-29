"""Abuse protection for the public API: rate limits, a request size cap and security headers. In-process (one backend); a shared store comes with a second replica.

- Public routes are limited PER SOURCE ADDRESS: enrollment (a stolen-token guess costs one request each), the installer and downloads, the maintainer's admin routes.
- Authenticated traffic is limited PER CREDENTIAL, not per address: a whole datacenter of nodes behind one NAT address must not throttle itself.
- Repeated failed logins from one address (401) lock that address out for a minute, so a token or key cannot be guessed at speed.
Behind Caddy or nginx set TRUST_PROXY=1: the client address is then the LAST X-Forwarded-For entry (the one our own proxy appended; earlier ones are client-controlled).
Behind a Cloudflare Tunnel set TRUST_PROXY=cloudflare: the address is CF-Connecting-IP (the backend is reachable only through the tunnel, so only Cloudflare can set it).
"""
import hashlib
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse

from backend import settings

clock = time.time
_hits = defaultdict(deque)      # (rule, key) -> request times in the last minute
_fails = defaultdict(deque)     # address -> failed-login times in the last minute

# (path prefix, rule name, requests per minute per source address). First match wins.
PUBLIC_RULES = [("/v1/enroll", "enroll", 10), ("/v1/admin/", "admin", 30), ("/install.sh", "install", 30), ("/dl/", "download", 60),
                ("/cdn/m/", "cdn-manifest", 60), ("/cdn/stat", "cdn-stat", 120), ("/cdn/", "cdn", 120)]
CREDENTIAL_PER_MIN = 900         # one dashboard tab polls ~100 requests a minute; one node ~25
FAILS_PER_MIN = 30


def reset():
    _hits.clear()
    _fails.clear()


def client_ip(request: Request) -> str:
    if settings.TRUST_PROXY_MODE == "cloudflare":
        cf = request.headers.get("cf-connecting-ip", "")      # Cloudflare sets this itself and overwrites anything the client sent; our only way in is the tunnel
        if cf:
            return cf.strip()
    if settings.TRUST_PROXY:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[-1].strip()
    return request.client.host if request.client else "?"


def _over(bucket: deque, limit: int, now: float) -> bool:
    """Record one request; True if this one is over the limit for the last minute."""
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= limit:
        return True
    bucket.append(now)
    return False


def _prune(now: float):
    if len(_hits) > 100_000:                      # a flood of distinct keys cannot grow memory without limit
        for k in [k for k, v in _hits.items() if not v or now - v[-1] > 60]:
            del _hits[k]
        if len(_hits) > 100_000:
            _hits.clear()
    if len(_fails) > 100_000:
        _fails.clear()


def _refuse(status: int, detail: str, retry: int = 60):
    return JSONResponse({"detail": detail}, status_code=status, headers={"Retry-After": str(retry)})


def locked_out(ip: str, now: float) -> bool:
    q = _fails[ip]
    while q and now - q[0] > 60:
        q.popleft()
    return len(q) >= FAILS_PER_MIN


def install(app):
    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        limit = 70 << 20 if path.startswith("/v1/admin/") else settings.MAX_BODY_BYTES
        if int(request.headers.get("content-length") or 0) > limit:
            return _refuse(413, "request too large", 0)
        if settings.RATE_LIMITS:
            now, ip = clock(), client_ip(request)
            _prune(now)
            if locked_out(ip, now):
                return _refuse(429, "too many failed attempts; wait a minute")
            for prefix, name, per_min in PUBLIC_RULES:
                if path.startswith(prefix):
                    if _over(_hits[(name, ip)], per_min, now):
                        return _refuse(429, "too many requests")
                    break
            auth = request.headers.get("authorization")
            if auth and _over(_hits[("cred", hashlib.sha256(auth.encode()).hexdigest()[:24])], CREDENTIAL_PER_MIN, now):
                return _refuse(429, "too many requests for this account")
        response = await call_next(request)
        if settings.RATE_LIMITS and response.status_code == 401:
            _fails[client_ip(request)].append(clock())
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        if settings.PROD:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response
