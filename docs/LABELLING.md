# Labelling the recorded traffic

How the recordings from the VPS become training data. Design and reasoning: `LABELLING_PLAN.md`. This page is the how-to.

## Run it

```
python scripts/vps_deploy.py fetch-flows      # recordings -> data/vps/flows/
python scripts/vps_deploy.py fetch-logs       # auth.log, nginx logs -> data/vps/logs/
python ai/label_sources.py                    # -> data/labels/
python -m pytest tests/test_labelling.py      # the rules of labelling, on synthetic data
```

Thresholds live in `ai/labels.toml`. Change them there, never in the code; every run prints a hash of its inputs and of that file.

## What it writes (`data/labels/`)

| File | Content |
|---|---|
| `labels.parquet` | one row per recorded flow: `file`, `row`, `src`, `day`, `label`, `confidence`, `evidence` |
| `sources_report.csv` | one row per source address and UTC day, with the evidence in words |
| `summary.txt` | counts, and the three review lists below |

## The labels

| Label | Meaning | Used in training |
|---|---|---|
| `attack` | clear evidence from outside the model (failed SSH logins for unknown users, scanner user agent, probe paths, injection, bursts of unanswered connections or of many ports in a minute) | never as normal; evaluation only |
| `suspect` | weak evidence: repeated probes of commonly scanned ports that got no data back | not used until you decide it |
| `benign` | positive evidence: a successful SSH login that day (its failures were typos), normal web requests, ordinary two-way conversations, a known-good range | yes, full weight |
| `unknown` | no evidence either way (most of the internet's background) | yes, low weight (0.3) |
| `excluded` | attack evidence on a shared proxy address, so flows cannot be attributed | no |
| `own` | this machine's own addresses and the traffic it started | no |

A source can be `attack` on one day and `unknown` on another: labels are per address per UTC day. Recordings made before timestamps existed (format 1) are labelled once per source over the whole recording.

## Your part: the files in `data/labels/`

- `known_good*.txt`: addresses or networks (one per line or comma separated) that are never attackers. Private ranges, Tailscale, loopback and the cloud metadata range are built in.
- `own.txt`: this machine's own public and private addresses.
- `decisions.csv`: a human decision beats all evidence.

```
src,label,note,day
203.0.113.7,benign,my monitoring box,
198.51.100.0/24,attack,known botnet range,2026-11-24
```

`src` is an address or a network, `label` is one of attack/benign/unknown/excluded/own, `day` is optional (empty = every day). Run the tool again after editing.

## The review lists in `summary.txt`

1. **Flagged but no evidence of attack**: the model flagged them and nothing else supports it. Confirm the ones that are normal (decide `benign`): they become hard negatives (weight x5) in the next training.
2. **Suspects**: decide each one with a line in `decisions.csv`.
3. **Excluded**: attack evidence on a shared proxy: nothing to do, just know they are left out.
4. **Biggest unknown sources**: spot-check a few. This is the contamination you accept in training.

## Training on the labels

```
python ai/train_v3.py --labels data/labels/labels.parquet --holdout-day 2026-11-24 --model-version 3 --out models/candidate_v3
```

One whole day is never trained on. The report prints how many of its normal flows the model flags and how many of the real attackers' flows it catches. Judge a candidate on those two numbers only, then ship through the usual signed staged rollout.
