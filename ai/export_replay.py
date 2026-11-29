"""Dev tool: models/replay_sample.npz -> models/replay_sample.cbr, the same reference flows in a format the Rust agent reads without a zip library.
Layout (little endian): b"CBR1", u32 n, u32 n_features, n_features x (u16 len + utf8 name), n x n_features f32, n x u8 label, n x (u16 len + utf8 family)."""
import struct
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
z = np.load(ROOT / "models" / "replay_sample.npz", allow_pickle=False)
X, y, fam, names = z["X"].astype("<f4"), z["y"].astype(np.uint8), [str(f) for f in z["family"]], [str(f) for f in z["features"]]
out = b"CBR1" + struct.pack("<II", *X.shape)
for n in names:
    b = n.encode(); out += struct.pack("<H", len(b)) + b
out += X.tobytes() + y.tobytes()
for f in fam:
    b = f.encode(); out += struct.pack("<H", len(b)) + b
(ROOT / "models" / "replay_sample.cbr").write_bytes(out)
print("wrote models/replay_sample.cbr:", len(out), "bytes,", X.shape[0], "flows")
