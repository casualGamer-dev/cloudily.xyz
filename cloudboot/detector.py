"""Local detector: MLP over flow features (see ai/train_v2.py). Loads from models/, fine-tunable in place."""
import json
import threading
from pathlib import Path
from typing import Dict, List

import numpy as np

from cloudboot.mlp import MLP

MODELS = Path(__file__).resolve().parent.parent / "models"


def prep(X: np.ndarray, mean, std) -> np.ndarray:
    Z = np.sign(X) * np.log1p(np.abs(X))
    return ((Z - mean) / std).astype(np.float32)


class Detector:
    def __init__(self, weights: Path = MODELS / "cloudboot.bin", meta: Path = MODELS / "cloudboot_meta.json"):
        m = json.loads(Path(meta).read_text())
        self.features: List[str] = m["features"]
        self.mean, self.std = np.array(m["mean"], np.float32), np.array(m["std"], np.float32)
        self.threshold = m.get("threshold", 0.5)
        self.metrics = m.get("metrics", {})
        self.version = m.get("version", 1)
        self.baseline_fpr = None  # set by the first accepted fine-tune; caps cumulative FPR drift
        self.net = MLP.from_bytes(Path(weights).read_bytes(), len(self.features))
        self.lock = threading.Lock()

    def vector(self, feats: Dict[str, float]) -> np.ndarray:
        return np.array([float(feats.get(f, 0.0)) for f in self.features], np.float32)

    def score(self, X: np.ndarray) -> np.ndarray:
        """X: (n, n_features) raw feature matrix -> malicious probability per row."""
        X = np.atleast_2d(X)
        with self.lock:
            return self.net.predict(prep(X, self.mean, self.std))

    def predict(self, feats: Dict[str, float]) -> float:
        return float(self.score(self.vector(feats))[0])
