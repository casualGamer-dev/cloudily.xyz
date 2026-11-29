"""Spike: can a Privy-custodied Stellar wallet sign Soroban transactions for ThreatShare?  (REDESIGN_PLAN.md 7b)

Question: Privy raw_sign signs a 32-byte hash with ed25519. Soroban `require_auth(reporter)` needs (a) the
transaction envelope signature and (b) authorization-entry signatures. When the reporter IS the transaction's
source account, simulation returns SOURCE_ACCOUNT credentials, so (b) needs no separate signature and (a) alone
is enough. This spike proves (a) offline and (b) + the Privy API facts on testnet.

  python spikes/privy_soroban_spike.py                  offline self-check (no network, no Privy): signature plumbing
  python spikes/privy_soroban_spike.py --testnet        creates a Privy wallet, funds it via friendbot, publishes
                                                         one ThreatShare report() signed ONLY through Privy raw_sign
                                                         needs PRIVY_APP_ID, PRIVY_APP_SECRET, CLOUDBOOT_CONTRACT
Testnet mode touches the network and Privy; run it only when told to.
"""
import os
import sys
import time
from pathlib import Path

import requests
from stellar_sdk import Account, Keypair, Network, SorobanServer, TransactionBuilder, scval
from stellar_sdk.soroban_rpc import GetTransactionStatus
from stellar_sdk.decorated_signature import DecoratedSignature

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PRIVY = "https://api.privy.io"


def load_env(path: Path = Path(__file__).resolve().parent.parent / ".env"):
    """Minimal .env reader (KEY=VALUE lines); real environment variables win."""
    for line in path.read_text().splitlines() if path.exists() else []:
        k, sep, v = line.partition("=")
        if sep and v.strip() and not k.startswith("#"):
            os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


class LocalSigner:
    """Stand-in for Privy with a local key: lets the offline check run with the exact same code path."""

    def __init__(self, kp: Keypair):
        self.kp, self.address = kp, kp.public_key

    def sign_hash(self, digest: bytes) -> bytes:
        return self.kp.sign(digest)


class PrivySigner:
    """Signs 32-byte hashes with a Privy server wallet. The app secret lives only where this runs (our backend)."""

    def __init__(self, app_id: str, app_secret: str, wallet_id: str = None, address: str = None):
        self.s = requests.Session()
        self.s.auth, self.s.headers["privy-app-id"] = (app_id, app_secret), app_id
        if wallet_id is None:
            w = self._post("/v1/wallets", {"chain_type": "stellar"})
            wallet_id, address = w["id"], w["address"]
        self.wallet_id, self.address = wallet_id, address

    def _post(self, path: str, body: dict) -> dict:
        r = self.s.post(PRIVY + path, json=body, timeout=30)
        r.raise_for_status()
        return r.json()

    def sign_hash(self, digest: bytes) -> bytes:
        out = self._post(f"/v1/wallets/{self.wallet_id}/raw_sign", {"params": {"hash": "0x" + digest.hex()}})
        return bytes.fromhex(out["data"]["signature"].removeprefix("0x"))


def sign_envelope(env, signer) -> None:
    """Attach a signature made by an external signer. Same effect as env.sign(keypair)."""
    sig = signer.sign_hash(env.hash())
    env.signatures.append(DecoratedSignature(Keypair.from_public_key(signer.address).signature_hint(), sig))


def build_report(address: str, account, contract: str, passphrase: str, indicator: str = "203.0.113.7"):
    return (
        TransactionBuilder(account, passphrase, base_fee=100)
        .add_time_bounds(0, int(time.time()) + 120)
        .append_invoke_contract_function_op(contract, "report", [
            scval.to_address(address), scval.to_string(indicator), scval.to_uint32(1), scval.to_uint32(90),
            scval.to_uint32(1), scval.to_bytes(bytes(32)), scval.to_string("https://example.invalid/r"),
        ])
        .build()
    )


def selfcheck():
    kp = Keypair.random()
    contract = "CBROXX544IMGQ6QTI3GR2P57CTHLKIJ5VXY2QXYAF4OF3TVIUFDELG4K"
    env = build_report(kp.public_key, Account(kp.public_key, 1), contract, Network.TESTNET_NETWORK_PASSPHRASE)
    sign_envelope(env, LocalSigner(kp))
    assert len(env.signatures) == 1
    ref = build_report(kp.public_key, Account(kp.public_key, 1), contract, Network.TESTNET_NETWORK_PASSPHRASE)
    ref.signatures.append(kp.sign_decorated(env.hash()))  # the SDK's own signing of the same hash
    assert env.signatures[0] == ref.signatures[0], "external signer differs from Keypair.sign_decorated"
    kp.verify(env.hash(), env.signatures[0].signature)  # raises if the attached signature is wrong
    print("offline ok: external-signer plumbing attaches a valid ed25519 signature over tx.hash()")


def testnet():
    load_env()
    app_id, secret, contract = (os.environ.get(k) for k in ("PRIVY_APP_ID", "PRIVY_APP_SECRET", "CLOUDBOOT_CONTRACT"))
    if not (app_id and secret and contract):
        sys.exit("set PRIVY_APP_ID, PRIVY_APP_SECRET, CLOUDBOOT_CONTRACT")
    rpc = SorobanServer(os.getenv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org"))
    signer = PrivySigner(app_id, secret)
    print("Privy wallet:", signer.wallet_id, signer.address)
    assert signer.address.startswith("G"), "Privy Stellar address is not a G... StrKey: adapt the signer"  # open doc question
    r = requests.get("https://friendbot.stellar.org", params={"addr": signer.address}, timeout=30)
    print("friendbot:", r.status_code)
    time.sleep(8)
    env = build_report(signer.address, rpc.load_account(signer.address), contract, Network.TESTNET_NETWORK_PASSPHRASE)
    env = rpc.prepare_transaction(env)  # simulate -> footprint, resource fee, auth entries (open question: source-account creds?)
    auths = env.transaction.operations[0].auth
    print("auth entries:", [a.credentials.type.name for a in auths])  # expect SOROBAN_CREDENTIALS_SOURCE_ACCOUNT
    sign_envelope(env, signer)
    sent = rpc.send_transaction(env)
    print("send:", sent.status, sent.hash)
    for _ in range(60):
        t = rpc.get_transaction(sent.hash)
        if t.status != GetTransactionStatus.NOT_FOUND:
            print("result:", t.status)
            assert t.status == GetTransactionStatus.SUCCESS, t
            print("PASS: Privy raw_sign alone authorised a Soroban report() call")
            return
        time.sleep(1)
    sys.exit("not confirmed in 60s")


if __name__ == "__main__":
    selfcheck()
    if "--testnet" in sys.argv:
        testnet()
