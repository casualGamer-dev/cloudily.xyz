"""Dev tool: reference data for the Rust chain client (agent-rs/src/stellar.rs), written to tests/golden/rust/chain.json.

For each contract call it records: the unsigned transaction envelope the Python SDK builds (fixed sequence and time bounds), the raw simulation
response from Stellar testnet (read-only simulation, nothing is submitted), the transaction after the SDK's prepare_transaction() (Soroban data, auth,
resource fee), the envelope signed with a fixed test key and its hash, and for reads the decoded result. The Rust code must reproduce every byte.

Needs network access to the Soroban RPC and AGGREGATOR_STELLAR_SECRET in .env (only its PUBLIC key is used, and only as an existing funded account).
Run:  python ai/make_golden_chain.py
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from stellar_sdk import Keypair, Network, SorobanServer, TransactionBuilder, scval  # noqa: E402
from stellar_sdk import xdr as sx  # noqa: E402
from stellar_sdk.soroban_rpc import SimulateTransactionResponse  # noqa: E402

import run  # noqa: E402

run.load_env()
RPC = os.getenv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org")
PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
CONTRACT = os.environ["CLOUDBOOT_CONTRACT"]
SOURCE = Keypair.from_secret(os.environ["AGGREGATOR_STELLAR_SECRET"]).public_key   # public key only
TEST_KEY = Keypair.from_raw_ed25519_seed(bytes(range(32)))                          # fixed key for the signing check
TIME_MAX = 1_900_000_000

server = SorobanServer(RPC)
account = server.load_account(SOURCE)
SEQ = account.sequence


def rpc(method, params):
    r = requests.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=60)
    r.raise_for_status()
    return r.json()["result"]


def build(fn, args):
    from stellar_sdk import Account
    params = []
    for kind, v in args:
        params.append({"address": scval.to_address, "string": scval.to_string, "u32": scval.to_uint32,
                       "bytes": lambda x: scval.to_bytes(bytes.fromhex(x))}[kind](v))
    return (TransactionBuilder(Account(SOURCE, SEQ), PASSPHRASE, base_fee=100).add_time_bounds(0, TIME_MAX)
            .append_invoke_contract_function_op(CONTRACT, fn, params).build())


def native(xdr_b64):
    return scval.to_native(sx.SCVal.from_xdr(xdr_b64)) if xdr_b64 else None


def case(fn, args, write):
    tx = build(fn, args)
    built = tx.to_xdr()
    raw = rpc("simulateTransaction", {"transaction": built})
    out = {"fn": fn, "args": args, "write": write, "built_xdr": built, "sim": raw}
    if "error" in raw:
        out["sim_error"] = raw["error"]
        return out
    if write:
        sim = SimulateTransactionResponse.model_validate(raw)
        prepared = server.prepare_transaction(build(fn, args), simulate_transaction_response=sim)
        out["assembled_xdr"] = prepared.to_xdr()
        prepared.sign(TEST_KEY)
        out["signed_xdr"] = prepared.to_xdr()
        out["tx_hash"] = prepared.hash().hex()
    else:
        out["result_xdr"] = raw["results"][0]["xdr"] if raw.get("results") else None
        out["native"] = native(out["result_xdr"])
    return out


def jsonable(o):
    if isinstance(o, bytes):
        return o.hex()
    if hasattr(o, "address"):
        return o.address
    if isinstance(o, dict):
        return {k: jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [jsonable(v) for v in o]
    return o


digest = hashlib.sha256(b"golden report").hexdigest()
cases = [
    case("report", [("address", SOURCE), ("string", "203.0.113.9"), ("u32", 1), ("u32", 90), ("u32", 1), ("bytes", digest), ("string", "http://127.0.0.1:9000/v1/artifacts/" + digest)], True),
    case("count", [], False),
    case("list", [("u32", 0), ("u32", 5)], False),
    case("get_admin", [], False),
    case("get_round", [], False),
    case("get_submissions", [("u32", 7)], False),
    case("get_current_model", [], False),
]
for c in cases:
    if "native" in c:
        c["native"] = jsonable(c["native"])
doc = {"passphrase": PASSPHRASE, "contract": CONTRACT, "source": SOURCE, "sequence": SEQ, "time_max": TIME_MAX,
       "test_key_public": TEST_KEY.public_key, "test_key_seed_hex": bytes(range(32)).hex(), "cases": cases}
out = ROOT / "tests" / "golden" / "rust" / "chain.json"
out.write_text(json.dumps(doc, indent=1))
print("wrote", out, "|", [(c["fn"], "ERR " + c["sim_error"][:60] if "sim_error" in c else "ok") for c in cases])
