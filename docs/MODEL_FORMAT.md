# Detector model format (CBM1)

The detector is an MLP: `N_IN (45) -> 128 -> 64 -> 1`, ReLU, dropout 0.1 while training only, sigmoid on the output.
Input rows are first prepared with `prep()` in `cloudboot/detector.py`: `sign(x) * log1p(|x|)`, then `(z - mean) / std` using the
`mean` / `std` in `models/cloudboot_meta.json`.

## File / wire layout (`models/cloudboot.bin`, agent `model.bin`, artifacts on the platform, on-chain `model_hash`)

| Offset | Content |
|---|---|
| 0 | magic `CBM1` (4 bytes) |
| 4 | `W1` (128 x 45), `b1` (128), `W2` (64 x 128), `b2` (64), `W3` (1 x 64), `b3` (1) |

All arrays are little-endian float32, row-major, torch `nn.Linear` layout (`y = x @ W.T + b`).
Total size is exactly `4 + 4 * 14209 = 56,840` bytes. A reader must reject any other length, a wrong magic, and any NaN or infinity.
There is no pickle, no zip and no header to parse, so a peer's file cannot execute anything.

## Training step (what `MLP.fit` and the later Rust port must do)

Loss: mean binary cross-entropy with logits. Optimizer: Adam, bias-corrected, `betas = (0.9, 0.999)`, `eps = 1e-8`, no weight decay.
Dropout (inverted, p = 0.1) on the first hidden layer's activations during training only.

## Federated averaging

`FedAvg` is the sample-count-weighted mean of each of the six arrays (`aggregator.py: fedavg`), with each submission's weight capped at
`MAX_SAMPLE_WEIGHT`.

## Reference vectors

`tests/golden/mlp_golden.npz` (made by `ai/make_golden.py` from the original torch model) holds raw inputs and the reference scores,
plus one training batch with the reference gradient and the weights after one Adam step. `tests/test_mlp.py` checks the numpy
implementation against it to 1e-5; the Rust agent must pass the same check.
