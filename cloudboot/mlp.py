"""The detector network, framework-free: MLP N_IN -> 128 -> 64 -> 1 (ReLU, dropout 0.1 while training), numpy only.

Wire/disk format (docs/MODEL_FORMAT.md): b"CBM1" + little-endian float32 arrays in this order:
W1 (128, N_IN), b1 (128), W2 (64, 128), b2 (64), W3 (1, 64), b3 (1)   [torch nn.Linear layout: y = x @ W.T + b]
Parsing is a length check plus a finiteness check: no pickle, no code, nothing a peer can execute.
"""
from typing import List

import numpy as np

MAGIC = b"CBM1"
N_IN = 45
HIDDEN = (128, 64)


def _shapes(n_in: int) -> list:
    return [(HIDDEN[0], n_in), (HIDDEN[0],), (HIDDEN[1], HIDDEN[0]), (HIDDEN[1],), (1, HIDDEN[1]), (1,)]


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 0.5 * (1.0 + np.tanh(0.5 * x))   # stable for large |x|


def adam_step(params: list, grads: list, m: list, v: list, t: int, lr: float, b1=0.9, b2=0.999, eps=1e-8):
    """In-place Adam, same update rule as torch.optim.Adam (bias-corrected, no weight decay)."""
    for p, g, mi, vi in zip(params, grads, m, v):
        mi *= b1; mi += (1 - b1) * g
        vi *= b2; vi += (1 - b2) * g * g
        p -= (lr / (1 - b1 ** t)) * mi / (np.sqrt(vi) / np.sqrt(1 - b2 ** t) + eps)


class MLP:
    def __init__(self, params: List[np.ndarray]):
        self.p = [np.array(a, np.float32) for a in params]

    # ---- serialisation
    @classmethod
    def from_bytes(cls, data: bytes, n_in: int = N_IN) -> "MLP":
        shapes = _shapes(n_in)
        want = len(MAGIC) + 4 * sum(int(np.prod(s)) for s in shapes)
        if data[:4] != MAGIC:
            raise ValueError("not a CBM1 model file (legacy torch weights are no longer accepted)")
        if len(data) != want:
            raise ValueError(f"model file is {len(data)} bytes, expected {want}")
        flat = np.frombuffer(data, "<f4", offset=len(MAGIC))
        if not np.isfinite(flat).all():
            raise ValueError("model contains NaN or infinite weights")
        out, i = [], 0
        for s in shapes:
            n = int(np.prod(s)); out.append(flat[i:i + n].reshape(s)); i += n
        return cls(out)

    def to_bytes(self) -> bytes:
        return MAGIC + b"".join(np.ascontiguousarray(a, "<f4").tobytes() for a in self.p)

    def copy(self) -> "MLP":
        return MLP(self.p)

    # ---- inference
    def _forward(self, Z: np.ndarray, mask: np.ndarray = None):
        W1, b1, W2, b2, W3, b3 = self.p
        z1 = Z @ W1.T + b1
        a1 = np.maximum(z1, 0)
        if mask is not None:
            a1 = a1 * mask
        z2 = a1 @ W2.T + b2
        a2 = np.maximum(z2, 0)
        return (z1, a1, z2, a2), (a2 @ W3.T + b3)[:, 0]

    def predict(self, Z: np.ndarray) -> np.ndarray:
        """Z: prepared (n, N_IN) float32 matrix -> malicious probability per row."""
        return sigmoid(self._forward(Z)[1])

    # ---- training
    def grads(self, Z: np.ndarray, y: np.ndarray, mask: np.ndarray = None) -> List[np.ndarray]:
        """Gradients of mean BCE-with-logits. `mask` is the already-scaled dropout mask on the first hidden layer."""
        (z1, a1, z2, a2), z3 = self._forward(Z, mask)
        W1, _, W2, _, W3, _ = self.p
        dz3 = ((sigmoid(z3) - y) / len(Z))[:, None].astype(np.float32)
        dz2 = (dz3 @ W3) * (z2 > 0)
        da1 = dz2 @ W2
        if mask is not None:
            da1 = da1 * mask
        dz1 = da1 * (z1 > 0)
        return [dz1.T @ Z, dz1.sum(0), dz2.T @ a1, dz2.sum(0), dz3.T @ a2, dz3.sum(0)]

    def fit(self, Z: np.ndarray, y: np.ndarray, epochs: int, lr: float, batch: int = 128, dropout: float = 0.1, seed: int = None):
        rng = np.random.default_rng(seed)
        Z, y = np.asarray(Z, np.float32), np.asarray(y, np.float32)
        m, v, t = [np.zeros_like(a) for a in self.p], [np.zeros_like(a) for a in self.p], 0
        for _ in range(epochs):
            perm = rng.permutation(len(Z))
            for i in range(0, len(perm), batch):
                b = perm[i:i + batch]
                mask = ((rng.random((len(b), HIDDEN[0])) >= dropout) / (1 - dropout)).astype(np.float32) if dropout else None
                t += 1
                adam_step(self.p, self.grads(Z[b], y[b], mask), m, v, t, lr)
