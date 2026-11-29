"""FedAvg aggregator for cloudily.xyz (runs on our side, scheduled).

Reads the current round's model submissions from the ThreatShare contract, downloads each model from the platform
artifact store (sha256 must match the chain), averages weights (weight = declared sample count, capped), uploads the
global model to the store and commits it with set_current_model, then opens the next round. Needs the contract ADMIN key.

    AGGREGATOR_STELLAR_SECRET=<admin secret> CLOUDBOOT_CONTRACT=<id>     CLOUDILY_BACKEND=https://api.cloudily.xyz AGGREGATOR_TOKEN=<service token> python aggregator.py
"""
import os as _os

# One math thread per process: OpenBLAS otherwise allocates buffers per CPU core, which exhausts memory on small devices
# (and when several agents share a machine). Must be set before numpy is imported.
for _k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    _os.environ.setdefault(_k, "1")

import hashlib
import os
import sys
from pathlib import Path

import requests
from stellar_sdk import Keypair

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cloudboot.chain import Chain
from cloudboot.mlp import MLP


def _verify_submission(sub: dict) -> bool:
    """Verify the submitter's Stellar signature on round:hash:uri.

    Returns True if the signature is valid for the contributor's public key.
    Any malformed submission or bad signature returns False so the aggregator
    never averages an unverified model update.
    """
    try:
        message = f"{sub['round']}:{sub['model_hash']}:{sub['model_uri']}".encode()
        signature = bytes.fromhex(sub["signature"])
        kp = Keypair.from_public_key(sub["contributor"])
        kp.verify(hashlib.sha256(message).digest(), signature)  # raises if invalid; signers sign sha256(message)
        return True
    except Exception:
        return False


MAX_WEIGHT = int(os.environ.get("MAX_SAMPLE_WEIGHT", "1000"))  # sample_count is self-declared: cap its influence
MODEL_MAX_BYTES = 5_000_000


def fedavg(models: list, weights: list) -> MLP:
    total = sum(weights)
    return MLP([sum(w * m.p[i] for w, m in zip(weights, models)) / total for i in range(len(models[0].p))])


def _download(sub: dict, backend: str, token: str) -> dict:
    """Fetch a submitted model from OUR artifact store; the bytes must hash to the on-chain model_hash. Raw-float format: no pickle, nothing to execute."""
    if not sub["model_uri"].startswith(backend + "/v1/artifacts/"):
        raise ValueError("model uri is not on the platform artifact store")
    r = requests.get(sub["model_uri"], timeout=30, allow_redirects=False, stream=True, headers={"Authorization": "Bearer " + token})
    r.raise_for_status()
    body = r.raw.read(MODEL_MAX_BYTES + 1, decode_content=True)
    if len(body) > MODEL_MAX_BYTES or hashlib.sha256(body).hexdigest() != sub["model_hash"]:
        raise ValueError("model too large or hash mismatch")
    return MLP.from_bytes(body)


def main():
    secret = os.environ.get("AGGREGATOR_STELLAR_SECRET")
    contract = os.environ.get("CLOUDBOOT_CONTRACT")
    backend = os.environ.get("CLOUDILY_BACKEND", "").rstrip("/")
    token = os.environ.get("AGGREGATOR_TOKEN")
    min_subs = int(os.environ.get("MIN_SUBMISSIONS", "1"))

    if not secret:
        print("error: AGGREGATOR_STELLAR_SECRET not set", file=sys.stderr)
        sys.exit(1)
    if not contract:
        print("error: CLOUDBOOT_CONTRACT not set", file=sys.stderr)
        sys.exit(1)
    if not backend or not token:
        print("error: CLOUDILY_BACKEND and AGGREGATOR_TOKEN must be set", file=sys.stderr)
        sys.exit(1)

    os.environ["CLOUDBOOT_CONTRACT"] = contract
    chain = Chain(secret)
    if chain.get_admin() != chain.address:
        print("error: this key is not the contract admin", file=sys.stderr)
        sys.exit(1)

    round = chain.get_round()  # the contract owns round numbering; submissions are only accepted for it
    submissions = chain.get_submissions(round)
    print(f"Aggregating {len(submissions)} submissions for round {round}")

    models, weights = [], []
    for sub in submissions:
        if not _verify_submission(sub):
            print(f"skipping unverified submission from {sub['contributor'][:12]}...", file=sys.stderr)
            continue
        try:
            model = _download(sub, backend, token)
        except Exception as exc:
            print(f"skipping {sub['model_uri']}: {exc}", file=sys.stderr)
            continue
        models.append(model)
        weights.append(max(1, min(sub.get("sample_count", 1), MAX_WEIGHT)))

    if len(models) < min_subs or not models:
        print(f"Only {len(models)} valid models (need {max(min_subs, 1)}); round {round} stays open", file=sys.stderr)
        sys.exit(1)

    model_bytes = fedavg(models, weights).to_bytes()
    model_hash = hashlib.sha256(model_bytes).digest()
    model_hash_hex = model_hash.hex()

    uri = requests.put(f"{backend}/v1/artifacts/{model_hash_hex}", data=model_bytes, timeout=60,
                       headers={"Authorization": "Bearer " + token}).json()["url"]
    print(f"Aggregated model: {model_hash_hex[:12]}... at {uri}")

    try:
        print(f"Committed global model round {round}: {chain.set_current_model(round, model_hash, uri)}")
        print(f"Advanced to round {chain.advance_round() and round + 1}")
    except Exception as exc:
        print(f"failed to commit to chain: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
