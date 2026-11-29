# Labelling plan: telling attackers from normal visitors in what the nodes record

Written 2026-11-24. Part of `docs/DETECTION_PLAN.md` (steps M2 to M4 there). Nothing here is built yet; this is the plan to review first.

## 1. Why, and what "done" looks like

The model can only be as good as the "normal" traffic it learns from. The VPS recorder gives us thousands of flows, but they are **unlabelled**: mostly normal, with real scanners mixed in (we already found one: 80.94.92.234, SSH password guessing). Training on that blindly teaches the model that scanners are normal; judging the model by itself is circular (it just grades its own homework).

So we need **evidence from outside the model**. Done = a repeatable script that turns raw recordings plus the server's own logs into a labelled dataset:

- every flow gets `attack`, `benign`, `unknown` or `excluded`, with the **evidence codes** that led to it (so a person can audit any label);
- a one-page **review report** (top sources and every conflict) that a human can confirm in minutes;
- a **decisions file** where human answers are kept and re-applied automatically next time;
- the same labels feed three things: the clean "normal" set for training, the hard negatives, and the **first real-world attack examples** (the actual scanners), which give us a live recall measurement for the first time.

## 2. Evidence sources (all independent of the model)

| # | Source | What it proves | Where it comes from |
|---|---|---|---|
| E1 | `auth.log` (`secure` on RHEL) | failed or invalid-user SSH logins = attacker; `Accepted publickey` from an address = a real user | the node |
| E2 | nginx access logs | probe paths, scanner agents, injection strings, 404 walls = attacker; repeated 200s with a browser agent = visitor | the node (this VPS: shared nginx, other sites' visitors included; our own host, so fine) |
| E3 | our own rules (once built: SSH, SYN scan, port scan, web rules) | an independent rule fired | the agent's events |
| E4 | flow behavior with **correct** flag counts | many 1-2 packet flows with no reply = scan; full two-way conversations with data = ordinary | the recordings (the model's masked flag features are fine for rules: our meter counts honestly) |
| E5 | known-good ranges | traffic that is ours or expected: Cloudflare's published ranges (the tunnel), Tailscale 100.64.0.0/10, Docker and private ranges, your own addresses | a maintained list in `data/labels/known_good.txt` |
| E6 | public threat lists (FireHOL, Spamhaus DROP) | known scanner ranges | **off by default**, only if you say so (needs downloads) |
| E7 | human decisions | "this address is my friend / my monitoring / a customer" | `data/labels/decisions.csv`, wins over everything |

## 3. Turning evidence into a label (per source, per day)

**attack** (any one is enough):
- A1: at least 3 SSH failures or any invalid-user attempt within 10 minutes (one mistyped password is a person; an invalid user name is a scanner);
- A2: any web request that is conclusive (injection pattern, scanner user agent, 3 different probe paths), or 20+ 400/404 answers making up most of its requests;
- A3: one of our rules fired for it;
- A4: a scan pattern in the flows (N tiny flows without reply within a window);
- A5: on a public threat list (only if E6 is on).

**benign** (positive evidence and no attack evidence):
- B1: in a known-good range;
- B2: at least 2 web requests answered 2xx/3xx with a normal browser agent and no 4xx burst;
- B3: a successful key login (`Accepted publickey`);
- B4: only completed two-way flows with data (weak: counts but at lower confidence);
- B5: a human decision.

**excluded:** attack evidence on an address that is also a shared proxy (a Cloudflare address relaying an attacker): we cannot say whose flows are whose, so they stay out of training entirely.

**unknown:** no evidence either way. Most addresses land here. For training they count as normal but at a **lower weight** (default 0.3, tuned in experiments), because a few hidden attackers are in there.

Conflicts: attack evidence beats B2 to B4; a human decision beats everything; known-good beats nothing if attack evidence exists (it becomes `excluded`, see above).

Granularity: **per source per day**, and, once recordings carry timestamps, windowed (plus or minus 10 minutes around each log event). Old recordings without timestamps get one label per source for the whole recording.

## 4. The recorder must carry more (a small agent change, part of the next release)

Today a recorded row is `src, score, 45 features`. No time, no destination, no port. That limits matching to "by address" and cannot separate an SSH flow from a web flow.

New row (format version 2, with a `# format=2` header line): `ts_ms, src, dst, sport, dport, proto, score, 45 features`.
- The sensor currently hands the engine only `(source, features)`; it will hand over a small record with the flow key and first/last timestamps (the engine and model still use only what they used; the heuristics use the rest, which is plan step H3).
- Our own outgoing traffic is marked `dir=out` (the source is one of the host's own addresses), so it can be filtered.
- Size: about 30 bytes more per row; the 4 GB cap stays.
- The labeller reads both formats, so the data recorded so far stays usable.
- The recorder script picks up the new binary at its next hourly file, so the update path alone upgrades it.

## 5. The tooling

- `python scripts/vps_deploy.py fetch-logs`: copies `auth.log*` and nginx logs for the recorded time range to `data/vps/logs/` (git-ignored; they contain other people's addresses and stay on your machine).
- `ai/label_sources.py` stages: load recordings, load logs, parse evidence into one table `(src, ts, code, detail)`, aggregate per source and day, apply the rules above, join to flows, write outputs.
- Outputs (all git-ignored): `data/labels/labels.parquet` (one row per flow: `label`, `evidence`, `confidence`), `data/labels/sources_report.csv` (every source with its evidence, flows, model score statistics and label), `data/labels/summary.txt`.
- Parameters (thresholds, weights) live in one small `labels.toml`, versioned; every output records the script version and a hash of its inputs, so a model can say exactly which labels it was trained on.

## 6. Testing the labeller itself (it must be right before the model trusts it)

1. **Unit tests** with hand-made logs: each rule fires on its pattern and not on a normal user; conflicts resolve as written; both recording formats load.
2. **Synthetic ground truth in containers:** a real sshd and nginx, an attacker container guessing SSH passwords, probing paths and port scanning; a normal-user container browsing and logging in with a key. The labeller must say `attack` for the first and `benign` for the second. Target: attack precision at least 99%, and every planted attacker found.
3. **Cross-check on the real VPS data:** the evidence types are independent, so they should agree. Report how often a source is `attack` by logs but looks normal in flows, and the reverse; look at every disagreement by hand.
4. **Spot check:** 30 random `unknown` sources looked up (reverse DNS, whois) by a person; the report shows what fraction were actually attackers. That number is the contamination we accept.
5. **The report itself is reviewed by you** before the first retrain: top 50 to 100 sources by volume, every conflict, every source the model flags without other evidence.

## 7. How the labels are used

- **Clean normal set (training):** `benign` at weight 1.0 plus `unknown` at the lower weight; `attack` and `excluded` never.
- **Hard negatives:** flows that a model flags but that are `benign` (confirmed) get extra weight in the next retrain.
- **Real-world attack set:** flows from `attack` sources (the SSH and web scanners) become a small real evaluation set: our first measurement of live **recall**, kept out of training so it stays honest.
- **Held-out day:** one full day is never trained on; labels for it are used only to score the model.
- **Rule replay:** the heuristics are replayed over the labelled data; a rule may fire only on `attack` sources.

## 8. Steps

- [x] **L0. First pass on today's data** (`ai/label_quick.py`, 2026-11-24; result below). (addresses only, old format): match the 140 sources against the VPS's auth and nginx logs, produce the first review report. Fast, shows how many sources are provably bad or provably fine, and tests the whole idea before we invest more.
- [ ] **L1. Recorder format 2 and the sensor change** (timestamp, destination, ports, direction), in the same release as model v2 (0.1.3). Golden and unit tests updated.
- [ ] **L2. `fetch-logs`** command and the log parsers (sshd, nginx combined, rotated and compressed files).
- [ ] **L3. `known_good.txt`** (Cloudflare ranges, Tailscale, private, yours) and `decisions.csv`.
- [ ] **L4. `ai/label_sources.py`** with `labels.toml`, the outputs and the report.
- [ ] **L5. Tests:** unit tests, then the synthetic ground-truth containers, then the cross-check and spot check on the real data.
- [ ] **L6. Wire into training:** `train_v3.py --labels ...` (weights, hard negatives, the real-attack evaluation set, the held-out day).
- [ ] **L7. Documentation:** how to run it, what each label means, how to add a decision.

### L0 result (10,019 flows, 512 sources, 20 log files, the VPS's first ~hour)

| Label | Sources | Flows | v1 model flagged | candidate (v2) flagged |
|---|---|---|---|---|
| attack (scanners found in the logs and flows) | 14 | 988 | 1.5% of flows (7 of 14 sources) | 0.2% of flows (1 of 14 sources) |
| benign (known-good ranges such as Cloudflare, two-way conversations, normal web visits, key logins) | 26 | 6,889 | 26.8% | 0.0% |
| unknown (no evidence either way, e.g. Telegram, AWS, other cloud clients) | 472 | 2,142 | 58.6% | 0.0% |

What it tells us:
- **The false-alarm problem is real and the candidate removes it:** v1 flags more than a quarter of the provably normal flows and more than half of the unknown ones; the candidate flags none of either.
- **The candidate catches almost none of the real scanners (2 of 988 flows):** the model was trained on floods; SSH password guessing and port scanning look like small, quiet flows. v1 caught more of them only because it flags almost everything. **This is the case for the heuristics layer**: the SSH rule (the scanners have thousands of failed logins in `auth.log`) and the SYN-scan rule (hundreds of tiny unanswered flows from one address) would catch exactly these sources, with evidence a person can read.
- **Rules built from this evidence can be tested against it:** these 14 scanners are the first labelled real-world attack set (kept out of training).
- A labelling bug found and fixed: the server's own outbound traffic (43% of the flows at first) looked like a scan; scan patterns no longer count as evidence for known-good or own addresses.

## 9. Order of everything (labelling plus the rest of the detection plan)

1. **Today:** L0, the quick pass (and, if you agree, M1: ship model v2 together with recorder format 2 as release 0.1.3).
2. **Next 3 days (while data accumulates):** L2 to L5 and the heuristics H1 to H6; the SSH rule and the labeller share the same parser, so they are built together.
3. **After about 3 days of data:** run the labeller, review the report, **L6**, retrain v3, evaluate on the held-out day, release by staged rollout.
4. **Then:** per-node adaptive threshold; new model inputs only if the numbers ask for them.

## 10. Decisions I need from you

1. **Public threat lists (E6):** on or off? Off means no downloads; the labels rely on logs and behavior only. (Recommendation: off at first, try it later as a cross-check.)
2. **Reading the logs:** OK to copy `auth.log` and the nginx logs from the VPS to your PC (they include other projects' visitors, and stay local and git-ignored)?
3. **One release or two:** ship model v2 and recorder format 2 together as 0.1.3 (recommended: one update, one restart), or separately?
4. **Your own addresses:** which should be marked known-good (your home or office, monitoring)? You can give them later; they only sharpen the labels.

## 11. Risks

- **Hidden attackers in `unknown`:** accepted and measured by the spot check; mitigated by the lower weight and the held-out day.
- **A proxy hides the real address** (Cloudflare in front of the web sites): those sources become `excluded` instead of wrongly labelled.
- **Labels reflect one server:** each new machine (the Uno Q, customers) gets its own run of the same pipeline, with its own logs.
- **Rules and labels agreeing because they use the same evidence:** the model stays independent of the labels' evidence only if its inputs do not include it; we keep the log evidence out of the model's inputs.
- **Privacy:** recordings, logs, labels and reports hold visitors' addresses: all stay on your machines, git-ignored, never published, and are deleted when no longer needed.
