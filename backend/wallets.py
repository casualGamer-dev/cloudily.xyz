"""Node wallets and the signing policy. A node asks us to sign; we sign ONLY transactions that pass check_tx,
so a compromised node (or backend request) cannot make its wallet do anything but report/submit_model_update."""
import re
import time

import requests
from fastapi import HTTPException
from stellar_sdk import Address, Keypair, Network, TransactionEnvelope

from backend import settings

PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE if settings.TESTNET else Network.PUBLIC_NETWORK_PASSPHRASE
PRIVY = "https://api.privy.io"


class PrivyWallets:
    def __init__(self, app_id: str, secret: str):
        self.s = requests.Session()
        self.s.auth, self.s.headers["privy-app-id"] = (app_id, secret), app_id

    def _post(self, path: str, body: dict) -> dict:
        r = self.s.post(PRIVY + path, json=body, timeout=30)
        r.raise_for_status()
        return r.json()

    def create(self):
        w = self._post("/v1/wallets", {"chain_type": "stellar"})
        return w["id"], w["address"]

    def sign(self, wallet_id: str, digest: bytes) -> bytes:
        out = self._post(f"/v1/wallets/{wallet_id}/raw_sign", {"params": {"hash": "0x" + digest.hex()}})
        return bytes.fromhex(out["data"]["signature"].removeprefix("0x"))


class DevWallets:
    """DEV ONLY: keeps the secret in the database row. Refused in production."""

    def create(self):
        kp = Keypair.random()
        return "dev:" + kp.secret, kp.public_key

    def sign(self, wallet_id: str, digest: bytes) -> bytes:
        return Keypair.from_secret(wallet_id.removeprefix("dev:")).sign(digest)


def provider():
    if settings.PRIVY_APP_ID and settings.PRIVY_APP_SECRET:
        return PrivyWallets(settings.PRIVY_APP_ID, settings.PRIVY_APP_SECRET)
    if settings.PROD:
        raise RuntimeError("Privy is required in production")
    return DevWallets()


_balances: dict = {}      # address -> (checked_at, result); keeps the dashboard from asking Stellar on every refresh


def fund(address: str) -> bool:
    """Testnet top-up through friendbot. Returns whether friendbot accepted it (it rate-limits and sometimes fails)."""
    if not settings.FUND_VIA_FRIENDBOT:
        return False
    _balances.pop(address, None)
    return requests.get("https://friendbot.stellar.org", params={"addr": address}, timeout=60).ok


def balance(address: str, ttl: float = 60.0) -> dict:
    """The wallet's XLM balance, read from Horizon. exists=False: the account was never funded. exists=None: Stellar did not answer."""
    now = time.time()
    hit = _balances.get(address)
    if hit and now - hit[0] < ttl:
        return hit[1]
    try:
        r = requests.get(f"{settings.HORIZON_URL}/accounts/{address}", timeout=5)
        if r.status_code == 404:
            out = {"exists": False, "xlm": 0.0}
        else:
            r.raise_for_status()
            out = {"exists": True, "xlm": float(next((b["balance"] for b in r.json()["balances"] if b["asset_type"] == "native"), 0))}
    except Exception:
        return {"exists": None, "xlm": None, "low": False, "error": "Stellar did not answer"}   # not cached: try again next time
    out["low"] = out["xlm"] < settings.WALLET_LOW_XLM
    if len(_balances) > 2000:
        _balances.clear()
    _balances[address] = (now, out)
    return out


def check_tx(xdr: str, node_address: str) -> TransactionEnvelope:
    """The only transactions a node wallet signs: one invoke of OUR contract's report / submit_model_update,
    with this node as the source account, authorised by source-account credentials only."""
    try:
        env = TransactionEnvelope.from_xdr(xdr, PASSPHRASE)
        tx = env.transaction
        op = tx.operations[0]
        ic = op.host_function.invoke_contract
    except Exception:
        raise HTTPException(403, "not a contract-invoke transaction")
    if len(tx.operations) != 1 or tx.source.account_id != node_address:
        raise HTTPException(403, "wrong source or operation count")
    if op.source is not None and op.source.account_id != node_address:
        raise HTTPException(403, "wrong operation source")
    if Address.from_xdr_sc_address(ic.contract_address).address != settings.CONTRACT:
        raise HTTPException(403, "wrong contract")
    if ic.function_name.sc_symbol.decode() not in settings.ALLOWED_SIGN_FUNCTIONS:
        raise HTTPException(403, "function not allowed")
    if any(a.credentials.type.name != "SOROBAN_CREDENTIALS_SOURCE_ACCOUNT" for a in op.auth):
        raise HTTPException(403, "only source-account authorisation allowed")
    return env


_MSG = re.compile(r"^(\d{1,9}):([0-9a-f]{64}):(\S{1,300})$")


def check_message(message: bytes) -> bytes:
    """Model-update signatures cover `round:sha256:uri`; the uri must be OUR artifact url for that same hash."""
    m = _MSG.match(message.decode("utf-8", "replace"))
    if not m or m.group(3) != f"{settings.PUBLIC_URL}/v1/artifacts/{m.group(2)}":
        raise HTTPException(403, "message not allowed")
    return message
