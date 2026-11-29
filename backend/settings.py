"""Backend configuration: all environment variables, read once. CLOUDILY_ENV=production refuses unsafe defaults."""
import os
from pathlib import Path

ENV = os.getenv("CLOUDILY_ENV", "dev")                       # dev | production
PROD = ENV == "production"
DB_URL = os.getenv("DATABASE_URL", "sqlite:///./backend_data/backend.db")
PUBLIC_URL = os.getenv("PUBLIC_URL", "http://127.0.0.1:9000").rstrip("/")   # how nodes reach us; artifact URLs on-chain use it
STORAGE_DIR = Path(os.getenv("STORAGE_DIR", "./backend_data/artifacts"))
DASHBOARD_ORIGINS = [o for o in os.getenv("DASHBOARD_ORIGINS", "http://localhost:3002").split(",") if o]

PRIVY_APP_ID = os.getenv("PRIVY_APP_ID", "")
PRIVY_APP_SECRET = os.getenv("PRIVY_APP_SECRET", "")
DEV_AUTH = os.getenv("DEV_AUTH", "0" if PROD else "1") == "1"   # dashboard login via X-Dev-User header (never in production)

CONTRACT = os.getenv("CLOUDBOOT_CONTRACT", "CD2P7P734SXMFERKQ66JADDK663TM2D5FT7UTDAAFAFOGCAX7LLOIA4M")
RPC_URL = os.getenv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
TESTNET = os.getenv("STELLAR_NETWORK", "testnet") == "testnet"
FUND_VIA_FRIENDBOT = os.getenv("FUND_VIA_FRIENDBOT", "1" if TESTNET else "0") == "1"
HORIZON_URL = os.getenv("HORIZON_URL", "https://horizon-testnet.stellar.org" if TESTNET else "https://horizon.stellar.org")   # read-only: account balances
WALLET_LOW_XLM = float(os.getenv("WALLET_LOW_XLM", "10"))      # below this a node wallet is shown as low

PLATFORM_SECRET = os.getenv("PLATFORM_SIGNING_SECRET", "")   # ed25519 (Stellar S...): signs node commands, also the chain read account
AGGREGATOR_TOKEN = os.getenv("AGGREGATOR_TOKEN", "")         # service token for the aggregator to read/write artifacts

MIRROR_SEC = int(os.getenv("MIRROR_SEC", "30"))
MIRROR = os.getenv("CHAIN_MIRROR", "1") == "1"                   # background chain mirror (off in tests)
AGENT_IMAGE = os.getenv("AGENT_IMAGE", "cloudily/agent:latest")   # optional container image (the binary is the product: see packaging/)
AGENT_DOWNLOAD_URL = os.getenv("AGENT_DOWNLOAD_URL", "").rstrip("/")   # where install.sh downloads the agent from; empty = this backend's /dl
AGENT_DIST_DIR = Path(os.getenv("AGENT_DIST_DIR", "./dist"))         # build output of packaging/build_release.py, served at /dl when no URL is set
SIGN_RATE_PER_MIN = int(os.getenv("SIGN_RATE_PER_MIN", "30"))
ARTIFACT_TTL_DAYS = int(os.getenv("ARTIFACT_TTL_DAYS", "30"))   # = contract record lifetime
EVENT_TTL_DAYS = int(os.getenv("EVENT_TTL_DAYS", "7"))
RELEASES_DIR = os.getenv("RELEASES_DIR", "")                    # where published release binaries are stored; default: <AGENT_DIST_DIR>/releases
RELEASE_ADMIN_TOKEN = os.getenv("RELEASE_ADMIN_TOKEN", "")     # the maintainer's publishing token; unset = publishing disabled
RELEASE_PUBKEY_HEX = os.getenv("RELEASE_PUBKEY_HEX") or (Path(__file__).resolve().parent.parent / "packaging" / "release-pubkey.hex").read_text().strip()
MAX_ARTIFACT_BYTES = 5_000_000
RATE_LIMITS = os.getenv("RATE_LIMITS", "1") == "1"                # abuse protection (backend/limits.py); off only in tests
TRUST_PROXY_MODE = os.getenv("TRUST_PROXY", "0")                  # 0 = direct | 1 = behind a proxy that appends X-Forwarded-For (Caddy, nginx) | cloudflare = behind a Cloudflare Tunnel (CF-Connecting-IP)
TRUST_PROXY = TRUST_PROXY_MODE in ("1", "cloudflare")
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", str(6 << 20)))   # request body cap (artifacts are limited to 5 MB)
RULE_RETENTION_DAYS = int(os.getenv("RULE_RETENTION_DAYS", "7"))   # finished rules (revoked, rejected, expired) are deleted after this
MAX_PENDING_RULES = int(os.getenv("MAX_PENDING_RULES", "500"))      # per node: a flood of proposals cannot fill the database
PENDING_RULE_HOURS = int(os.getenv("PENDING_RULE_HOURS", "24"))     # an unanswered proposal expires after this
ALLOWED_SIGN_FUNCTIONS = {"report", "submit_model_update"}   # what a node wallet may ever sign

L7_RULES = ("ssh-bruteforce", "port-scan", "syn-scan", "scanner", "scanner-ua", "injection", "bruteforce", "probing", "flood")   # the log and flow rules a node can switch off, named as the agent names them
DEFAULT_NODE_CONFIG = {
    "update": {"mode": "manual", "channel": "stable"},   # auto = follow the channel (staged rollout) | manual = an administrator sends "update" | pinned = hold this version
    "mode": "off",                 # off (detect and log only) | approve (a person approves each rule) | auto (enforce at once); the customer chooses in the dashboard
    "enforce": False,              # legacy mirror of mode == "auto" (older agents read it)
    "min_confirmations": 2, "min_severity": 60, "block_ttl_sec": 3600,
    "malicious_threshold": 0.5, "publish_min_hits": 2, "block_min_hits": 3, "hit_window_sec": 60,
    "l7": {"enabled": True, "scan_paths": 3, "bad_requests": 20, "login_fails": 10, "inject_hits": 2, "rate_per_10s": 300, "ssh_fails": 5, "ssh_fails_day": 10, "ssh_fails_week": 20, "scan_ports": 15, "scan_silent": 10, "disabled": []},   # web-log detection thresholds (the agent reads logs named in CLOUDILY_LOGS)
    "trust_ban_threshold": -3,
}


def check_production():
    if not PROD:
        return
    missing = [k for k, v in {"PRIVY_APP_ID": PRIVY_APP_ID, "PRIVY_APP_SECRET": PRIVY_APP_SECRET,
                              "PLATFORM_SIGNING_SECRET": PLATFORM_SECRET, "AGGREGATOR_TOKEN": AGGREGATOR_TOKEN}.items() if not v]
    if missing:
        raise RuntimeError(f"production needs: {', '.join(missing)}")
    if DEV_AUTH:
        raise RuntimeError("DEV_AUTH must be off in production")
    bad = [o for o in DASHBOARD_ORIGINS if not o.startswith("https://") or "localhost" in o or "127.0.0.1" in o]
    if not DASHBOARD_ORIGINS or bad:
        raise RuntimeError(f"DASHBOARD_ORIGINS must be the https dashboard address(es) in production (got {DASHBOARD_ORIGINS or 'nothing'})")
    if RATE_LIMITS and not TRUST_PROXY:
        raise RuntimeError("set TRUST_PROXY=1 in production: the backend runs behind Caddy, and without it every client looks like the proxy and shares one rate limit")
