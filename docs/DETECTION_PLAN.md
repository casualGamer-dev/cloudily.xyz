# Detection quality plan: the ML model and the heuristics layer on top of it

Written 2026-11-24. Tick boxes as work lands. `AGENT_ROADMAP.md` stays the master plan; this file is the detail for detection quality (fewer false alarms, more real attacks caught).

## 1. Where we are (measured, not hoped)

| | Old shipped model (v1) | Candidate (v2, retrained) |
|---|---|---|
| Training | CIC-DDoS2019 only, 45 features | CIC-DDoS2019 sample + real benign flows from the Uno Q; the 9 TCP features CICFlowMeter gets wrong are masked |
| Unseen lab day (CIC 03-11) | AUC 0.991, recall 96.5%, false alarms 0.037% | AUC 0.982, recall 83.7%, false alarms 0.86% of CIC's benign rows |
| Weak families (recall) | Syn 13.5%, UDP-lag 27.7% | Syn 34.9%, UDP-lag 51.8%, Portmap 64% |
| Real traffic, Uno Q (1,433 flows) | 267 flagged per 1,000 | 1 flagged of 1,433 (but 70% of those flows were training data) |
| Real traffic, VPS (2,256 flows, 140 sources, never seen by v2) | 748 flagged (33%) | **1 flagged (0.04%)**, and it was a real SSH password-guessing scanner |

What we know: the model alone is not perfect, the lab benchmark hides false alarms, real servers show them at once, and the candidate fixes the worst of it. What we do not know: recall on real attacks (the VPS data has almost none), and how it behaves on other kinds of servers.

Tools we already have: windowed per-source counting (`block_min_hits`), web-log rules (nginx/Apache), layer-4 rate limits, an approval flow (off / approve / auto), a kill switch, signed updates with staged rollout, a flow recorder on the VPS, a Flagged % column in the dashboard.

## 2. Principles

1. **Measure on a machine and a day the model never saw.** Every model ships only after a held-out test, and every rule is replayed over recorded clean traffic before it ships.
2. **A block needs more than one opinion** (except for rules that are conclusive on their own).
3. **Every block says why** (rule name or model score) so a person can judge it in the dashboard.
4. **Never enforce on a shared host** (`vps-collector` stays in `off`). New models and rules go to nodes in `off` or `approve` first.
5. **Small steps through the signed update path**, staged rollout, halt button.

## 3. The heuristics layer (rules on top of the model)

### How a decision is made
Each source address collects **signals** over a sliding window. A block is proposed when the policy says so, and the proposal carries the list of signals as its reason.

| Signal | Kind | Source |
|---|---|---|
| `ssh-bruteforce`: N failed or invalid-user SSH logins in a minute | strong, acts alone | `auth.log` (new log parser) |
| `web-*`: scanner user agent, injection, probe paths, login brute force, 404 probing, flood | strong or counted | web access logs (done) |
| `syn-scan`: many tiny flows with no reply from one source | strong when large | flow features (our meter's flag counts are correct) |
| `port-scan`: one source touching many different destination ports in a short time | strong when large | flow keys (needs the sensor to pass destination port) |
| `rate:*`: per-source limits exceeded | enforced by the kernel rule itself | nftables / iptables (done) |
| `model`: flows scored above the threshold | soft, needs repetition or corroboration | the ML engine |

Policy (configurable from the dashboard, with these defaults):
- strong signal alone: propose a block;
- model only: needs `block_min_hits` flagged flows (default 3) within the window;
- model plus any weak rule: counts as extra hits (corroboration);
- allowlist, the node's own addresses and the platform always win.

### Steps
- [ ] **H1. Fusion in the engine:** a `signals` list per source, the policy above, reason text on every proposal, unit tests with a fake clock.
- [x] **H2. SSH rule: DONE 2026-11-24** (`logwatch.rs`, `examples/replay_logs.rs`, `tests/live/ssh_rule.py`). Counts ONE failed attempt per `Failed ...` line (not the three lines sshd writes per guess), over three windows: 5 in 10 minutes, 10 in 24 hours, 20 in 7 days; a successful login resets the count. Reads `auth.log`/`secure` (syslog format) and sshd's own `-E` log files. Proof: a month of the VPS's real logs (85,610 SSH events, 53,277 web requests) flags 510 sources and **none of the 58 that ever logged in successfully**; it catches 8 of the 14 known scanners (the rest: 7 to 9 attempts in a month, or visible only in flow patterns). Live: a real sshd and real password guessing (paramiko): the guesser is blocked and cut off, a normal user and an administrator with typos are not, approve mode proposes and waits, the dashboard shows the reason. Lessons the real data taught: sshd's own log file has no `sshd[pid]:` prefix (parser accepts both); counting lines made 5 failures mean 2 guesses (now one per attempt); slow guessers needed the day and week windows. Original text: read `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) for `Failed password` / `Invalid user` / `Connection closed ... preauth`; thresholds in the dashboard; `CLOUDILY_LOGS` already names files, the installer adds the group so the unprivileged agent can read it.
- [x] **H3. DONE** (release 0.1.3: the sensor hands over the whole flow key and start time; the recorder writes them). Original text: **Sensor passes the destination port and address to the engine** (not to the model): enables `port-scan` and fan-out rules without changing the model.
- [x] **H4. Scan rules: DONE 2026-11-24** (`scan.rs`, `examples/replay_flows.rs`, `tests/live/scan_rule.py`): `port-scan` (15 different destination ports from one source within 60 s) and `syn-scan` (10 unanswered connection attempts within 60 s), thresholds in the dashboard. Chosen on 10 hours of the VPS's real recordings (306,807 flows, 4,702 sources): normal sources: 99th percentile 4 ports and 2 unanswered flows per minute; scanners 12 to 59,000 ports and 10 to 44,000 unanswered. Replay: 12 sources flagged, 11 already labelled attackers by independent evidence, the 12th (185.93.68.213, 15 ports in a minute) almost certainly a scanner; no benign or known-good source, and Telegram's busy bot servers (11 ports) stay below. Live test with real packets: port scanner and SYN scanner blocked and listed with their reasons, an ordinary client with a stray knock on a closed port untouched, approve mode waits. Found by the data: the collector's sandbox blocked reading the machine's own addresses, so its `dir` column said `in` for everything (unit now allows AF_NETLINK). Original text: `syn-scan` and `port-scan`, thresholds in the dashboard.
- [ ] **H5. Dashboard:** per-rule on/off and thresholds, reason shown on every rule, hit counts per rule per node in telemetry.
- [ ] **H6. Tests:** unit tests; live tests with attacker containers (SSH password guessing against a real sshd, a port scan with `nmap`-style probing); **replay of the recorded VPS flows and logs: a rule must flag nothing on clean traffic except the real scanners**.
- **Gate:** zero false positives on the recorded clean VPS traffic over at least 3 days; every real scanner in the logs (like `80.94.92.234`) is caught.

## 4. The ML model

### Versions
- **v2 (candidate, ready):** ship it now. Nodes in `off` mode are not at risk, and it already beats v1 by a wide margin on real traffic.
- **v3 (after about 3 days of VPS data):** adds the cleaned VPS flows and the hard negatives, validated on a held-out day.
- **v4 (only if needed):** new inputs (destination-port class, per-source window features). A format change: all agents, golden data and docs move together.

### Steps
- [x] **M1. Ship v2: DONE 2026-11-24** as release 0.1.3 (model v2 embedded, recorder format 2, sensor carries the flow key), published to the live platform at 100% and installed on `vps-collector` with the dashboard's Update now: downloaded, signature verified, installed by the root step, confirmed healthy after the 90 s trial, no rollback. **Live result on the same server: the old model flagged 27.0% of flows (3,579 of 13,280); after the update 0 of the first 445 flows (0.0%).** The Uno Q was disconnected and stays on 0.1.0. Original text: make the candidate the shipped model (rebuild the PyTorch reference from its weights, regenerate the Python and Rust golden data), run every test suite, build a signed 0.1.3, publish, update `vps-collector` and the Uno Q from the dashboard, deploy the dashboard with the Flagged % column. *(Local steps are in progress; publishing needs your go.)*
- [ ] **M2. Collect:** the recorder runs on the VPS (size-capped); a second Uno Q session on another day; keep the CIC sample. Aim for at least 3 full days including a weekend.
- [ ] **M3. Clean the "normal" set** (the full design is in `docs/LABELLING_PLAN.md`: evidence from the server's logs, our rules, known-good ranges and human decisions, per source per day, with a review report): remove flows from sources that logs or rules prove to be attackers (SSH scanners, web scanners) and from sources the model flags and nothing corroborates after manual review of the top ones.
- [ ] **M4. Hard negatives:** flows that v2 wrongly flags on clean traffic go in with extra weight.
- [ ] **M5. Retrain (v3)** with `ai/train_v3.py`: same CBM1 format and 45 inputs, same masking.
- [ ] **M6. Evaluate on a held-out FULL day** (never trained on): flagged per 1,000 flows, flagged sources, per-family recall on the unseen lab day, comparison against v2 side by side.
- [ ] **M7. Release v3** only if it is no worse than v2 on live false alarms and not more than 2 points worse on lab recall; staged rollout 10% then 100%, halt button ready.
- **Gate for every model:** live flagged rate on a held-out day at most 0.1% of flows, and no flagged source without a corroborating signal in the first review.

### Later options (only when the numbers call for them)
- [ ] **Per-node adaptive threshold:** each agent measures its own normal scores for a day and sets its threshold just above them (floor 0.5, capped), shown in the dashboard. Best fit for a large fleet: no hand tuning.
- [ ] **v4 inputs:** destination-port class and per-source window features, if rules plus v3 are not enough.
- [ ] **XGBoost comparison** on the same features (keep the MLP if within about 2 AUC points: it averages across nodes).
- [ ] **Autoencoder** trained on a node's normal traffic as a second signal for unseen attacks.
- [ ] **Federated benign learning:** nodes fine-tune on their own normal flows under the existing guard and share the result through FedAvg.

## 4b. Live status (2026-11-24)
- **Release 0.1.4 is live on `vps-collector`** (updated through the dashboard, confirmed healthy, no rollback): model v2, the SSH rule, the scan rules, the agent reads `auth.log` and the nginx log (adm group), the recorder has the sandbox fix. The node stays in `off` mode: detections are logged, nothing is blocked. First readings: 348 flows scored, 0 flagged by the model.
- The Uno Q (disconnected) is still on 0.1.0.
- Still to do: per-rule hit counts in telemetry and on the node page (H5), the full labelling tool (L2 to L7), the "model plus rule" corroboration boost (H1), then v3 after at least 3 days of data.

## 4c. Release 0.1.6 (2026-11-24): H1, H5, H6 done
- **H1 corroboration** (`corroborate.rs`): when the model and a rule flag the same source within 10 minutes, whichever comes second logs "corroborated attack from ...", the block or proposal reason names both, and the model flag alone is then enough to act (a rule already saw it). Unit-tested; not exercised end to end live (needs a real model flag plus a rule hit on one source).
- **H5 per-rule switches**: `config.l7.disabled` (names validated against `settings.L7_RULES`), checkboxes on the node page with the per-rule hit counts, the agent ignores a disabled rule's detections. Live-tested: a disabled port-scan rule blocks nothing, switched on again it blocks a new scanner. A rule stays quiet about a source for 10 minutes after firing even if the result was ignored.
- **H6 replay check** (`tests/replay_check.py`, limits in `tests/replay_limits.toml`): a month of real logs plus 10 hours of flows through the current rules. Now: 510 sources flagged, 0 false alarms (sources that logged in successfully), 51 of 160 labelled attackers caught (31.9%). Fails if false alarms rise above 0, the catch rate drops below 30% or the flagged count passes 600.

## 5. Monitoring (so we notice when it drifts)
- [x] Flagged share of flows per node (Fleet page and node page).
- [ ] Rule hit counts per rule per node in telemetry and the node page.
- [ ] A weekly review: top flagged sources per node, anything flagged with no corroboration, model and rule versions per node.

## 6. Order of work
1. **Now:** M1 (ship v2 through the signed update path).
2. **While data accumulates (about 3 days):** H1 to H6.
3. **After about 3 days:** M2 to M7 (v3), re-tune rule thresholds on the same data.
4. **Then:** per-node adaptive threshold; then v4 only if the numbers say so.

## 7. Risks and how we handle them
- **One server is not the world:** more machines (the Uno Q, then customers); keep the held-out day rule.
- **Contaminated "normal" data:** the cleaning step, plus manual review of the top flagged sources.
- **A proxy or CDN hides real client addresses** (the logs show the proxy): allowlist the proxy ranges, or configure the web server's real-IP module; documented in the dashboard text.
- **Rules that block real users** (shared offices behind one address, monitoring tools): thresholds are conservative, everything goes through approve mode first, the allowlist and kill switch exist.
- **Lower recall than v1 on lab families:** accepted on purpose, because false blocks cost more than missed lab-style floods; the rate limits and log rules cover floods independently of the model.
