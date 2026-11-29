"""Deploy the ThreatShare contract to Stellar TESTNET and init it with an admin (stellar CLI not required).

  python scripts/deploy_testnet.py

Admin key: AGGREGATOR_STELLAR_SECRET from .env, or a new one is generated, friendbot-funded and saved to .env.
It is the contract admin (only account that can commit global models / advance rounds), i.e. the aggregator key.
Writes CLOUDBOOT_CONTRACT to .env. Build the wasm first:
  cd soroban && cargo build --release --target wasm32v1-none -p threatshare
"""
import sys
import time
from pathlib import Path

import requests
from stellar_sdk import Keypair, Network, SorobanServer, TransactionBuilder, scval
from stellar_sdk import xdr as stellar_xdr
from stellar_sdk.soroban_rpc import GetTransactionStatus

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
WASM = ROOT / "soroban" / "target" / "wasm32v1-none" / "release" / "threatshare.wasm"
RPC = "https://soroban-testnet.stellar.org"
PASS = Network.TESTNET_NETWORK_PASSPHRASE


def env_get(key: str) -> str:
    for line in ENV.read_text().splitlines() if ENV.exists() else []:
        k, _, v = line.partition("=")
        if k.strip() == key and v.strip():
            return v.strip()
    return ""


def env_set(key: str, value: str):
    lines = ENV.read_text().splitlines() if ENV.exists() else []
    out, done = [], False
    for line in lines:
        if line.partition("=")[0].strip() == key:
            line, done = f"{key}={value}", True
        out.append(line)
    if not done:
        out.append(f"{key}={value}")
    ENV.write_text("\n".join(out) + "\n")


def send(rpc: SorobanServer, kp: Keypair, build) -> object:
    """build(TransactionBuilder) -> TransactionBuilder with the op appended. Simulates, signs, sends, waits; returns the return SCVal."""
    tx = build(TransactionBuilder(rpc.load_account(kp.public_key), PASS, base_fee=100).set_timeout(120)).build()
    tx = rpc.prepare_transaction(tx)
    tx.sign(kp)
    sent = rpc.send_transaction(tx)
    if sent.status == "ERROR":
        sys.exit(f"send failed: {sent.error_result_xdr}")
    for _ in range(90):
        r = rpc.get_transaction(sent.hash)
        if r.status != GetTransactionStatus.NOT_FOUND:
            break
        time.sleep(1)
    else:
        sys.exit(f"tx {sent.hash} not confirmed in 90s")
    if r.status != GetTransactionStatus.SUCCESS:
        sys.exit(f"tx {sent.hash} failed: {r.status} {r.result_xdr}")
    meta = stellar_xdr.TransactionMeta.from_xdr(r.result_meta_xdr)
    body = meta.v4 if meta.v == 4 else meta.v3
    return body.soroban_meta.return_value


def main():
    if not WASM.exists():
        sys.exit(f"missing {WASM}: build the contract first (see module docstring)")
    secret = env_get("AGGREGATOR_STELLAR_SECRET")
    if secret:
        kp = Keypair.from_secret(secret)
    else:
        kp = Keypair.random()
        env_set("AGGREGATOR_STELLAR_SECRET", kp.secret)
        print("generated admin/aggregator key, saved to .env as AGGREGATOR_STELLAR_SECRET")
    print("admin:", kp.public_key)
    rpc = SorobanServer(RPC)
    try:
        rpc.load_account(kp.public_key)
    except Exception:
        r = requests.get("https://friendbot.stellar.org", params={"addr": kp.public_key}, timeout=60)
        print("friendbot:", r.status_code)
        r.raise_for_status()
        time.sleep(6)

    wasm_hash = scval.to_native(send(rpc, kp, lambda b: b.append_upload_contract_wasm_op(WASM.read_bytes())))
    print("wasm hash:", wasm_hash.hex())
    contract = scval.to_native(send(rpc, kp, lambda b: b.append_create_contract_op(wasm_hash.hex(), kp.public_key))).address
    print("contract:", contract)
    send(rpc, kp, lambda b: b.append_invoke_contract_function_op(contract, "init", [scval.to_address(kp.public_key)]))
    print("init done, admin set")
    env_set("CLOUDBOOT_CONTRACT", contract)
    print("saved CLOUDBOOT_CONTRACT to .env")


if __name__ == "__main__":
    main()
