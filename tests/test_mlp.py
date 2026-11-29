"""The numpy MLP must match the reference torch implementation (tests/golden, made by ai/make_golden.py) and reject bad model files."""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cloudboot.detector import Detector, prep  # noqa: E402
from cloudboot.mlp import MLP, N_IN, adam_step  # noqa: E402

G = np.load(ROOT / "tests" / "golden" / "mlp_golden.npz")


def _flat(net: MLP) -> np.ndarray:
    return np.concatenate([a.ravel() for a in net.p])


def test_scores_match_torch():
    d = Detector()
    assert np.abs(d.score(G["X"]) - G["scores"]).max() < 1e-5


def test_one_adam_step_matches_torch():
    net = MLP.from_bytes(Detector().net.to_bytes())
    assert np.abs(_flat(net) - G["p0"]).max() == 0
    g = net.grads(G["Zb"], G["yb"])                                   # dropout off, like torch's eval() run
    assert np.abs(np.concatenate([x.ravel() for x in g]) - G["g"]).max() < 1e-5
    adam_step(net.p, g, [np.zeros_like(a) for a in net.p], [np.zeros_like(a) for a in net.p], 1, 5e-4)
    # 1e-4, still far below the learning rate (5e-4): the model masks 9 inputs (their weights see gradients near 1e-9) and Adam turns tiny float32
    # differences in such gradients into step differences of up to ~2e-5, while a real error would show up as steps of about 5e-4.
    assert np.abs(_flat(net) - G["p1"]).max() < 1e-4


def test_roundtrip_and_rejects_bad_files():
    raw = Detector().net.to_bytes()
    assert MLP.from_bytes(raw).to_bytes() == raw
    with pytest.raises(ValueError, match="CBM1"):
        MLP.from_bytes(b"PK\x03\x04" + raw[4:])                       # e.g. an old torch zip
    with pytest.raises(ValueError, match="bytes"):
        MLP.from_bytes(raw[:-4])
    bad = bytearray(raw); bad[8:12] = np.float32(np.nan).tobytes()
    with pytest.raises(ValueError, match="NaN"):
        MLP.from_bytes(bytes(bad))
    assert N_IN == len(Detector().features)


def test_fit_separates_two_clusters():
    rng = np.random.default_rng(0)
    net = MLP.from_bytes(Detector().net.to_bytes())
    Z = np.vstack([rng.normal(-1, .3, (200, N_IN)), rng.normal(1, .3, (200, N_IN))]).astype(np.float32)
    y = np.r_[np.zeros(200), np.ones(200)]
    net.fit(Z, y, epochs=20, lr=1e-3, seed=1)
    assert (net.predict(Z[:200]) < .5).mean() > .95 and (net.predict(Z[200:]) > .5).mean() > .95


def test_fedavg_matches_golden():
    """Frozen reference for FedAvg (tests/golden/rust, made by ai/make_golden_rust.py): sample-count weighted mean, one count far above the cap."""
    from aggregator import MAX_WEIGHT, fedavg
    d = ROOT / "tests" / "golden" / "rust"
    a, b = (MLP.from_bytes((d / f).read_bytes()) for f in ("fedavg_a.cbm1", "fedavg_b.cbm1"))
    want = MLP.from_bytes((d / "fedavg_out.cbm1").read_bytes())
    capped = [max(1, min(c, MAX_WEIGHT)) for c in (3, 50_000)]
    assert capped == [3, MAX_WEIGHT]
    got = fedavg([a, b], capped)
    assert max(np.abs(x - y).max() for x, y in zip(got.p, want.p)) < 1e-6
    uncapped = fedavg([a, b], [3, 50_000])
    assert max(np.abs(x - y).max() for x, y in zip(uncapped.p, want.p)) > 1e-4      # the cap really changes the result
