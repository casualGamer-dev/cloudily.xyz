"""One-off / dev tool: torch weights (models/cloudboot.pt) -> framework-free CBM1 file (models/cloudboot.bin).
The agent never imports torch; only training and this converter do (requirements-dev.txt)."""
import sys
from pathlib import Path

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudboot.mlp import MLP


def to_cbm1(state_dict) -> bytes:
    order = ["0.weight", "0.bias", "3.weight", "3.bias", "5.weight", "5.bias"]   # nn.Sequential(Linear, ReLU, Dropout, Linear, ReLU, Linear)
    return MLP([state_dict[k].numpy() for k in order]).to_bytes()


if __name__ == "__main__":
    src, dst = Path("models/cloudboot.pt"), Path("models/cloudboot.bin")
    dst.write_bytes(to_cbm1(torch.load(src, map_location="cpu", weights_only=True)))
    print(f"{src} -> {dst} ({dst.stat().st_size} bytes)")
