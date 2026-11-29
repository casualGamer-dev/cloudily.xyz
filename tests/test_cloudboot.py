"""Fast checks for the parts that must not break: flow meter definitions and the fine-tuning safety guard.

Run: python -m pytest tests/test_cloudboot.py   (or python tests/test_cloudboot.py)
"""
import sys
from pathlib import Path

import hashlib

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cloudboot.detector import Detector  # noqa: E402
from cloudboot.learn import finetune  # noqa: E402

Z = np.load(Path(__file__).resolve().parent.parent / "models" / "replay_sample.npz")
X, Y, FAM = Z["X"], Z["y"], Z["family"]


def test_flowmeter_selfcheck():
    import runpy
    runpy.run_module("cloudboot.flowmeter", run_name="__main__")


def test_finetune_learns_real_attack():
    d = Detector()
    # a family the shipped model is WEAK on (it detects most of the rest from training): learning a new attack is only visible there.
    weak = X[(FAM == "WebDDoS") & (Y == 1)][:8]
    r = finetune(d, weak, X[Y == 0][:600])
    assert r["accepted"], r
    assert r["after"]["attack_recall"] > r["before"]["attack_recall"]


def test_poisoned_report_is_rejected():
    """A malicious peer labels benign-looking traffic as attack. The guard must refuse to adopt that model."""
    d = Detector()
    benign = X[Y == 0]
    poison, pool = benign[:60], benign[60:660]
    w0 = d.net.to_bytes()
    r = finetune(d, poison, pool)
    assert not r["accepted"], r
    assert d.net.to_bytes() == w0  # weights untouched


def test_aggregator_verify_submission():
    """Aggregator must reject model updates with invalid Stellar signatures."""
    from aggregator import _verify_submission
    from stellar_sdk import Keypair

    kp = Keypair.random()
    message = b"1:abc123:https://example.com/model.pt"
    signature = kp.sign(hashlib.sha256(message).digest())
    sub = {
        "round": 1,
        "model_hash": "abc123",
        "model_uri": "https://example.com/model.pt",
        "signature": signature.hex(),
        "contributor": kp.public_key,
    }
    assert _verify_submission(sub) is True

    # Tampered URI should fail verification
    sub_tampered = dict(sub)
    sub_tampered["model_uri"] = "https://evil.com/model.pt"
    assert _verify_submission(sub_tampered) is False

    # Bad signature hex should fail
    sub_bad_sig = dict(sub)
    sub_bad_sig["signature"] = "00" * 32
    assert _verify_submission(sub_bad_sig) is False


def test_node_verify_model_update():
    """Node must reject global model with invalid aggregator signature."""
    from cloudboot.agent import _verify_model_update
    from stellar_sdk import Keypair

    kp = Keypair.random()
    model = {
        "round": 1,
        "model_hash": "abc123",
        "model_uri": "https://example.com/model.pt",
        "signature": kp.sign(hashlib.sha256(b"1:abc123:https://example.com/model.pt").digest()).hex(),
        "contributor": kp.public_key,
    }
    assert _verify_model_update(model) is True

    # Tampered URI should fail
    model_tampered = dict(model)
    model_tampered["model_uri"] = "https://evil.com/model.pt"
    assert _verify_model_update(model_tampered) is False

    # Bad signature should fail
    model_bad_sig = dict(model)
    model_bad_sig["signature"] = "00" * 32
    assert _verify_model_update(model_bad_sig) is False


def test_global_model_must_come_from_admin():
    """A valid signature from a non-admin key (anyone can make one) must not be accepted."""
    from cloudboot.agent import _verify_model_update
    from stellar_sdk import Keypair

    admin, evil = Keypair.random(), Keypair.random()
    msg = b"1:abc123:https://example.com/model.pt"
    mk = lambda kp: {"round": 1, "model_hash": "abc123", "model_uri": "https://example.com/model.pt",
                     "signature": kp.sign(hashlib.sha256(msg).digest()).hex(), "contributor": kp.public_key}
    assert _verify_model_update(mk(admin), admin.public_key) is True
    assert _verify_model_update(mk(evil), admin.public_key) is False


def test_fetch_checks_hash_and_model_loads_safely():
    import hashlib
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import pytest
    from cloudboot import agent

    body = Detector().net.to_bytes()
    sha = hashlib.sha256(body).hexdigest()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    agent.AGENT = {"backend_url": base, "api_key": "k"}
    try:
        got = agent.fetch_model(f"{base}/v1/artifacts/{sha}", sha)
        assert got.to_bytes() == body
        with pytest.raises(ValueError, match="hash mismatch"):
            agent.fetch_model(f"{base}/v1/artifacts/{sha}", "00" * 32)
        with pytest.raises(ValueError, match="artifact store"):   # peer data may only come from the platform store
            agent.fetch_model(f"http://127.0.0.1:{srv.server_port + 1}/v1/artifacts/{sha}", sha)
        with pytest.raises(ValueError, match="artifact store"):
            agent.fetch_model(f"{base}/other/{sha}", sha)
    finally:
        srv.shutdown()


def test_agent_has_no_server_dependency():
    """The client agent must not even import a web framework: it only calls out."""
    import subprocess
    code = "import sys, cloudboot.agent; bad = [m for m in ('fastapi', 'uvicorn', 'starlette', 'flask') if m in sys.modules]; sys.exit(1 if bad else 0)"
    root = str(Path(__file__).resolve().parent.parent)
    assert subprocess.run([sys.executable, "-c", code], cwd=root).returncode == 0


def test_fedavg_weights():
    from aggregator import fedavg
    from cloudboot.mlp import MLP

    a, b = MLP([np.zeros(2)]), MLP([np.ones(2) * 4])
    assert fedavg([a, b], [3, 1]).p[0].tolist() == [1.0, 1.0]


def test_finetune_guards_known_attacks():
    d = Detector()
    r = finetune(d, X[(FAM == "Syn") & (Y == 1)][:8], X[Y == 0][:600], anchor=X[(FAM == "DrDoS_UDP") & (Y == 1)][:20])
    assert "anchor_recall" in r["before"] and "anchor_recall" in r["after"]
    if r["accepted"]:
        assert d.baseline_fpr is not None


if __name__ == "__main__":
    test_flowmeter_selfcheck()
    test_finetune_learns_real_attack()
    test_poisoned_report_is_rejected()
    test_aggregator_verify_submission()
    test_node_verify_model_update()
    test_global_model_must_come_from_admin()
    test_fetch_checks_hash_and_model_loads_safely()
    test_agent_has_no_server_dependency()
    test_fedavg_weights()
    test_finetune_guards_known_attacks()
    print("all ok")
