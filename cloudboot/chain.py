"""Stellar/Soroban client for the ThreatShare contract. Reads are free (simulation); writes cost ~fractions of a cent."""
import hashlib
import logging
import os
import time
from typing import Dict, List, Optional

from stellar_sdk import Keypair, Network, SorobanServer, TransactionBuilder, scval
from stellar_sdk import xdr as stellar_xdr
from stellar_sdk.decorated_signature import DecoratedSignature
from stellar_sdk.soroban_rpc import GetTransactionStatus

logger = logging.getLogger(__name__)

RPC_URL = os.getenv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
PASSPHRASE = os.getenv("STELLAR_NETWORK_PASSPHRASE", Network.TESTNET_NETWORK_PASSPHRASE)
CONTRACT_ID = os.getenv("CLOUDBOOT_CONTRACT", "CD2P7P734SXMFERKQ66JADDK663TM2D5FT7UTDAAFAFOGCAX7LLOIA4M")  # testnet ThreatShare with admin/rounds (scripts/deploy_testnet.py)


class _Failed(Exception):
    pass


class LocalSigner:
    """Signs with a key held in this process (aggregator/admin, dev, tests)."""

    def __init__(self, kp: Keypair):
        self.kp, self.address = kp, kp.public_key

    def sign_envelope(self, env) -> None:
        env.sign(self.kp)

    def sign_message(self, message: bytes) -> bytes:
        return self.kp.sign(hashlib.sha256(message).digest())   # all signers sign sha256(message) (Privy raw_sign takes a hash)


class RemoteSigner:
    """Signs through the platform backend (which holds the node's Privy wallet). The node never sees a key.
    sign_tx(xdr) -> 64-byte signature over the tx hash; sign_msg(bytes) -> 64-byte signature."""

    def __init__(self, address: str, sign_tx, sign_msg):
        self.address, self._tx, self._msg = address, sign_tx, sign_msg

    def sign_envelope(self, env) -> None:
        sig = self._tx(env.to_xdr())
        env.signatures.append(DecoratedSignature(Keypair.from_public_key(self.address).signature_hint(), sig))

    def sign_message(self, message: bytes) -> bytes:
        return self._msg(message)


class Chain:
    def __init__(self, secret: Optional[str] = None, *, address: Optional[str] = None, signer=None):
        """Pass a secret (local key), or a signer (+ its address), or just an address for read-only use."""
        if secret:
            signer = LocalSigner(Keypair.from_secret(secret))
        self.signer = signer
        self.address = signer.address if signer else address
        self.kp = getattr(signer, "kp", None)
        self.rpc = SorobanServer(RPC_URL)
        self.fees_stroops = 0  # cumulative fee paid by this node (1 XLM = 10^7 stroops)
        self.tx_count = 0

    def _invoke(self, fn: str, params: list, write: bool):
        if not write:
            tx = self._build(fn, params)
            sim = self.rpc.simulate_transaction(tx)
            if sim.error:
                raise RuntimeError(sim.error)
            return scval.to_native(stellar_xdr.SCVal.from_xdr(sim.results[0].xdr)) if sim.results else None
        for attempt in range(3):
            try:
                return self._send(fn, params)
            except _Failed as e:  # included but not applied (e.g. state moved after simulation): safe to re-simulate and retry
                logger.warning("%s failed on-chain (%s), attempt %d/3", fn, e, attempt + 1)
                if attempt == 2:
                    raise RuntimeError(str(e))

    def _build(self, fn: str, params: list):
        acct = self.rpc.load_account(self.address)
        return (
            TransactionBuilder(acct, PASSPHRASE, base_fee=100)
            .add_time_bounds(0, int(time.time()) + 120)
            .append_invoke_contract_function_op(CONTRACT_ID, fn, params)
            .build()
        )

    def _send(self, fn: str, params: list) -> str:
        # Simulate first: adds the footprint, resource fee and auth entries a Soroban tx needs. Without it the
        # network accepts the submission but never applies it. The node is the tx source account and the
        # reporter, so the auth entry is SOURCE_ACCOUNT credentials, covered by the envelope signature.
        tx = self.rpc.prepare_transaction(self._build(fn, params))
        self.signer.sign_envelope(tx)
        sent = self.rpc.send_transaction(tx)
        if sent.status == "ERROR":
            raise RuntimeError(f"send failed: {sent.error_result_xdr}")
        # Poll for confirmation (best effort; testnet can be slow)
        confirmed = False
        for _ in range(60):
            r = self.rpc.get_transaction(sent.hash)
            if r.status != GetTransactionStatus.NOT_FOUND:
                confirmed = True
                break
            time.sleep(1)
        if confirmed:
            try:
                self.fees_stroops += stellar_xdr.TransactionResult.from_xdr(r.result_xdr).fee_charged.int64
            except Exception:
                pass
            if r.status != GetTransactionStatus.SUCCESS:
                raise _Failed(f"tx {sent.hash} status={r.status}")
        else:
            logger.warning("tx %s not confirmed within 60s; may still be pending", sent.hash)
        self.tx_count += 1
        return sent.hash

    def report(self, indicator: str, attack_type: int, severity: int, defense: int, digest: bytes, uri: str) -> str:
        """Publish a threat. The full payload stays off-chain at `uri`; only its sha256 `digest` goes on-chain."""
        params = [
            scval.to_address(self.address),
            scval.to_string(indicator),
            scval.to_uint32(attack_type),
            scval.to_uint32(severity),
            scval.to_uint32(defense),
            scval.to_bytes(digest),
            scval.to_string(uri),
        ]
        return self._invoke("report", params, write=True)

    def count(self) -> int:
        return int(self._invoke("count", [], write=False) or 0)

    def list(self, start: int, limit: int = 50) -> List[Dict]:
        rows = self._invoke("list", [scval.to_uint32(start), scval.to_uint32(limit)], write=False) or []
        return [
            {
                "indicator": r["indicator"],
                "attack_type": r["attack_type"],
                "severity": r["severity"],
                "defense": r["defense"],
                "payload_hash": r["payload_hash"].hex(),
                "payload_uri": r["payload_uri"],
                "first_reporter": r["first_reporter"].address,
                "first_seen": r["first_seen"],
                "reporters": [a.address for a in r["reporters"]],
            }
            for r in rows
        ]

    def get_admin(self) -> Optional[str]:
        a = self._invoke("get_admin", [], write=False)
        return a.address if a else None

    def get_round(self) -> int:
        return int(self._invoke("get_round", [], write=False) or 0)

    def advance_round(self) -> str:
        return self._invoke("advance_round", [scval.to_address(self.address)], write=True)

    def _signed(self, fn: str, round: int, model_hash: bytes, model_uri: str, *extra) -> str:
        sig = self.signer.sign_message(f"{round}:{model_hash.hex()}:{model_uri}".encode())
        params = [scval.to_address(self.address), scval.to_uint32(round), scval.to_bytes(model_hash),
                  scval.to_string(model_uri), scval.to_bytes(sig), *extra]
        return self._invoke(fn, params, write=True)

    def submit_model_update(self, round: int, model_hash: bytes, model_uri: str, sample_count: int = 1) -> str:
        """Sign and publish a model update for `round` (must be the contract's current round)."""
        return self._signed("submit_model_update", round, model_hash, model_uri, scval.to_uint32(sample_count))

    def set_current_model(self, round: int, model_hash: bytes, model_uri: str) -> str:
        """Admin only: commit the aggregated global model."""
        return self._signed("set_current_model", round, model_hash, model_uri)

    @staticmethod
    def _update(r: Dict) -> Dict:
        return {
            "contributor": r["contributor"].address,
            "round": r["round"],
            "model_hash": r["model_hash"].hex(),
            "model_uri": r["model_uri"],
            "signature": r["signature"].hex(),
            "sample_count": r["sample_count"],
            "submitted_at": r["submitted_at"],
        }

    def get_submissions(self, round: int) -> List[Dict]:
        rows = self._invoke("get_submissions", [scval.to_uint32(round)], write=False) or []
        return [self._update(r) for r in rows]

    def get_current_model(self) -> Optional[Dict]:
        rows = self._invoke("get_current_model", [], write=False) or []
        return self._update(rows[0]) if rows else None
