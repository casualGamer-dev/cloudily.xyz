# Agent roadmap: edge-ready, then Rust

Target: the agent runs on production servers (hundreds to thousands of them). The Arduino Uno Q
(Debian 13, aarch64, 4 cores, 3.6 GB RAM) is the **test server**, not the target. If it runs well
there, it runs well on the weakest device we care about.

Tick the boxes as work lands. Each phase has an exit test; do not start the next phase until it passes.

## Status at a glance (updated 2026-11-22)

| Phase | What | Status |
|---|---|---|
| 0 | Validate the model | parity done, first retrain is a candidate; resumes after the VPS collects benign data |
| 1 | Remove PyTorch from the Python agent | done |
| 2 | Fix the Python hot paths (capture, bounded memory, batched firewall) | **done**, 1-hour soak passed (2026-11-22) |
| 3 | Port the agent to Rust (the agent as it is today) | **ported and stress-tested**: 41 Rust tests, 4-agent container test on testnet, 2.84 MB binary, ~6x the Python agent's peak throughput; soak passed (14 MB, 11% CPU); models embedded; start-up reconciliation done; open: installer proof (container and systemd on the board), signing key, board cross-device test |
| 4 | Protection features in Rust: control plane (modes, approvals, kill switch, editable rules), layer 4 rate limits, per-source scoring, log-based layer 7 detection | **next** (before the VPS) |
| 5 | Production readiness: auth hardening, signed updates and release key, batched publishing, load and security tests | after Phase 4, before the VPS |

Branches: `platform-v1` (pushed to GitHub: contract, backend, dashboard, the Python agent, packaging, docs) and `rust-agent` (the Rust port, `agent-rs/`; local, not pushed yet). `Model-V1.1` is unchanged.
Left untracked on purpose: `.playwright-mcp/`, `.serena/`, `graphify-out/`, `spikes/`, `models/updates/` (tool and runtime output),
and the old `PROJECT_PLAN.md` and diagrams (moved out of the repo).

## Where we are (measured, 2026-11-22)

Local stack on Docker (Postgres, FastAPI backend, Next.js dashboard) plus Stellar testnet passes end to end:
detect, block, upload, publish hash on chain, peers fetch and verify, block, fine-tune, FedAvg round.
Real firewall enforcement verified in Linux containers (iptables and nftables, block and revoke).
A real second node (Arduino Uno Q, Python agent, real nftables) learned an attack from the chain and blocked it.
`pytest tests`: 27 / 27.

### Stress test on the Uno Q

| Area | Result | Verdict |
|---|---|---|
| Detector, one flow at a time | 350 flows/s (2.9 ms) | fine |
| Detector, batched | 65,000 flows/s | not a bottleneck |
| Agent RAM | ~470 MB flat, no growth up to 20k pkt/s | fine, but ~300 MB is `torch` alone |
| Agent CPU idle | ~4% of one core | fine |
| Live capture | saturates one core at ~500 pkt/s, caps at 32-57 flows/s, 3 of 4 cores idle | **bottleneck** |
| Scapy parse cost | 486 us/packet (~2,000 pkt/s ceiling); plain `struct` parse is 3 us (~160x faster) | cause of the bottleneck |
| Firewall rule add | ~45-50 ms per rule, constant to 2,000 rules (one `nft` process per rule) | slow for bulk |
| Firewall list / revoke at 2,000 rules | 93 ms / ~110 ms | fine |
| Install footprint | 1.6 GB image, ~1 GB venv | too big for a fleet |
| Thermals under flood | 42-45 C, load ~1.1-1.4 on 4 cores | fine |

Not yet tested: multi-hour soak, federated round on the board, real attacker traffic from another host,
block TTL expiry on a long run, live capture in enforce mode with real traffic.

### Known issues

- No batching or fee cap on publishing (each IP is its own contract call).
- The Uno Q has reset itself twice without warning (2026-11-22/23): its log just stops, with no panic, out-of-memory kill or thermal event, once while idle and once a minute into a soak. Temperatures were about 42 C. Suspect the power supply or cable; check it before relying on long tests, and treat reliability claims as unproven until it is fixed.
- The board's Wi-Fi is unreliable (up to 30% ping loss at times); the test scripts retry connections.

## Decisions made

1. **Drop PyTorch.** The model is a 3-layer MLP (45 -> 128 -> 64 -> 1, 14,209 parameters, 58 KB). It does not need
   a framework. Plain matrix math (numpy now, `ndarray` or hand-written in Rust later) covers forward, backward
   and the FedAvg update. `candle` is the fallback if the model grows; `burn` is not needed.
2. **Move the agent to Rust, after** the Python agent is slimmed and the spec is frozen. Reasons: per-server footprint
   times thousands of servers, memory safety for a root process, one static binary with no Python on customer
   servers, no Scapy bottleneck.
3. **Do not do a blind rewrite.** The Python agent stays as the reference until the Rust agent passes the same
   golden vectors and the same test harness.
4. **Firewall layer first for rate limits, logs second, inline proxy last.** Our agent stays the firewall system.

The detail for detection quality (the heuristics layer, model v2/v3/v4, adaptive thresholds, evaluation gates) is in `docs/DETECTION_PLAN.md`.

## Phase 0: validate the model

Why first: the detector scored AUC 0.991 / recall 96.5% / FPR 0.037% on CIC-DDoS2019, but that is one lab dataset, and in live capture
the agent flagged benign traffic as attacks. Rate limits and log rules do not help if the core model misjudges live traffic, and the
answers here can change the training data and the features, so do this before the Rust port (Phase 3), which would otherwise have to follow any change.

Known weak spots (from the README and `STATUS.md`): recall on Syn 13.5%, UDP-lag 27.7%, WebDDoS 0% (no raw data to retrain on).

- [x] **Feature parity measured (2026-11-23)** (`ai/parity_check.py`, `ai/parity_tcp.py`; same packets through CICFlowMeter's published rows and our meter; pcap chunks 0750 and 0751 of CIC-DDoS2019 01-12, 77,000 flows compared).
      **UDP: all 45 features identical** (100% exact, incl. durations, IATs, lengths, rates). The only difference: flows of duration 0 get `Infinity` bytes/s from CICFlowMeter and 0 from us, which the training loader maps to the same value.
      **TCP: 9 of 45 features disagree** (7 matched TCP flows so far, a small sample): the six flag counts (SYN, FIN, RST, PSH, ACK, URG), `Fwd PSH Flags`, and `Packet Length Mean/Std`. Packet counts and byte totals agree exactly. CICFlowMeter's flag columns in this dataset are 0 or 1 and do not follow
      the packets (e.g. a flow with 34 ACK packets has ACK = 1; a flow with no FIN has FIN = 1), so the model trained on flag values that no honest meter reproduces; our true counts (ACK 34) are far outside what it saw. The same benign Google HTTPS flow is scored benign on CICFlowMeter's row and attack on ours.
      Decision: do not imitate the quirk. Drop or replace those 9 features and retrain (next item), then re-measure the live false-positive rate.
- [~] **First live false-positive measurement (2026-11-23), bad:** 10 minutes on the Uno Q with a mixed benign workload (HTTPS to 12 sites, DNS, ping, large downloads, apt),
      Rust agent `sniff --dump` (`tests/live/board/benign_capture.py`, data in `data/benign_board.csv`, not committed). **382 of 1,433 flows flagged = 267 per 1,000 flows** (CIC lab test: 0.37 per 1,000).
      The flagged flows are ordinary TCP connections (SYN/ACK/FIN, median 12 packets, 98% scored above 0.99); the unflagged are tiny 2-packet UDP/DNS flows. Cause found by the parity check above.
      Caveats: one host, one workload, 1,433 flows. Planned next: benign capture on a cloud VPS in dry-run mode (once login/Privy and deployment are done), held out from training.
- [~] **First retrain (candidate, NOT shipped; `models/candidate/`, `ai/build_sample.py` + `ai/train_v3.py`, 2026-11-23).** Trained on a sample of CIC 01-12 (all 44.5k benign, attacks capped at 500k per type, deduplicated: 1.06M attacks), the 9 disputed TCP features masked
      (zeroed, and mean 0 / std 1e9 in the metadata so agents need no change), plus 70% of the board's real benign flows (x20 weight). Tested on the unseen day CIC 03-11 (103,657 flows) and on the remaining 30% of the board capture.
      Real benign flows flagged: **old model 115 of 430 held-out (382 of all 1,433); new model 0 of 430 (1 of 1,433).** Unseen lab day: AUC 0.982 (old 0.991), recall 83.7% (old 96.5%), FPR on CIC benign 0.86% (old 0.037%), Syn recall 34.9% (old 13.5%), UDP-lag 51.8% (old 27.7%), Portmap 64%.
      Honest reading: it fixes the live false positives but is worse on the lab benchmark, and "0 of 430" is optimistic because those flows come from the same 10-minute capture and workload as the training flows. Not a validation: the real test is benign data from other
      machines and days (the VPS capture), held out from training. Also open: 0.86% FPR on the CIC benign flows (about 1 in 120) is still too high for blocking by itself, which supports the per-source layer.
- [x] **Independent validation of the candidate on the VPS (2026-11-24), the first honest one:** 2,256 flows from 140 different sources recorded by `vps-collector` in its first half hour (an internet-facing shared server: web, game panels, databases, SSH). The candidate never saw this machine.
      **Old shipped model: 748 of 2,256 flagged (33%, 25 sources). Candidate: 1 of 2,256 (0.04%).** The single flow the candidate flagged is a true positive: 80.94.92.234 has 17 lines in that server's SSH log (`Failed password for invalid user admin`), a password-guessing scanner.
      Caveats: half an hour, one server, and no labelled attacks here, so this measures false positives, not recall (recall on the unseen lab day was 83.7%, weak on Syn and Portmap; Phase 4 rate limits cover floods).
- [ ] **Live false-positive rate.** No need for one 24-hour run. Collect benign traffic in short sessions: two or three 2-3 hour sessions
      on different days on the laptop and the Uno Q (they do not have to run together), plus public benign captures replayed through our flow
      meter (for example CIC-IDS2017's benign day: hours of traffic in minutes), plus a cheap VPS running the agent in dry-run mode if one is
      available. Count flows scored malicious and record FPR per 1,000 flows with the sample size, so the number states how much it rests on.
      This is the number that decides whether blocking is safe.
- [ ] **Retrain with better data.** Add datasets with more variety (for example CIC-IDS2017, UNSW-NB15) and real benign flows from our own
      flow meter as negatives; retrain with `ai/train_v2.py`; regenerate `models/cloudboot.bin`, the metadata and the golden vectors
      (`ai/make_golden.py`). Report per-family recall with the fixed per-family reporting.
- [ ] **Score per source, not per flow.** Add windowed per-source features (flows, packets, distinct ports and destinations, SYN ratio over the
      last N seconds) so one odd flow does not decide a block. Decide whether this is extra model inputs or a rule layer on top of the score.
- [ ] **Offline model comparison.** Train XGBoost or LightGBM on the same features as a one-off experiment. If it is within about two AUC points
      of the MLP, keep the MLP (it averages across nodes with FedAvg and fine-tunes on a few flows; trees do not). If it wins by a lot,
      write down a hybrid design before changing anything.
- [ ] **Unseen attacks.** Only if recall on unseen families stays weak after the steps above: prototype an autoencoder trained on benign
      traffic as a second signal.
- [ ] **Live detection metrics in telemetry.** Report flows scored, flows flagged and the flagged ratio per node so false positives are visible fleet-wide.

Exit test:
- [ ] Feature parity report: per-feature differences, and a decision (fix the meter or retrain on it).
- [ ] Benign traffic measured on the Uno Q, the laptop and at least one public benign capture (sample sizes stated): live FPR documented, and a
      stated target (for example under 1 false block per host per week with `PUBLISH_MIN_HITS = 2`).
- [ ] New model beats the old one on held-out data and on the Syn / UDP-lag families, or the old one is kept with the reason written down.
- [ ] Any model change keeps the CBM1 format (or bumps it and updates `docs/MODEL_FORMAT.md`), golden vectors regenerated, `pytest tests` and `python run.py demo` pass.

## Phase 1: remove PyTorch from the Python agent

**Status: done (2026-11-22)** except the image-size target. Results: 31 tests pass (27 + 4 golden/format tests), `DEMO PASSED` on testnet
(round 7 -> 8, fresh node synced v8), Docker multi-device test and Uno Q cross-device test pass. Format spec: `docs/MODEL_FORMAT.md`.
Old torch-format global models on chain are rejected by the new parser; the next round is produced from new-format submissions.

Goal: same behaviour, a fraction of the size, and a frozen model spec the Rust port is tested against.

- [x] Define a framework-free weights format (flat float32 arrays plus a fixed layer layout and the feature
      mean/std). Pick one: `.npz` or safetensors-style raw buffers with a JSON header. Document it in `docs/MODEL_FORMAT.md`.
- [x] Reimplement `cloudboot/detector.py` with numpy only: forward pass, local fine-tune (backprop and optimizer),
      score, predict.
- [x] Convert `models/cloudboot.pt` to the new format. Keep a one-off conversion script; `.pt` is not shipped to agents.
- [x] Update `aggregator.py` and the model update flow (`_submit_model`, `_sync_global_model`, `fetch_model`) to use
      the new format. FedAvg stays server-side and may keep whatever it likes internally, but the **wire format** is the new one.
- [x] Generate **golden vectors**: fixed inputs, expected scores, expected weights after one fine-tune step. Committed under `tests/golden/`.
- [x] FedAvg golden vector added (2026-11-22): `tests/golden/rust/fedavg_{a,b,out}.cbm1`, two models with sample counts 3 and 50,000 (the cap
      `MAX_SAMPLE_WEIGHT` must change the result); checked in Python (`tests/test_mlp.py`) and in Rust (`agent-rs/tests/golden.rs`).
- [x] Remove `torch` from `requirements.txt` and the `Dockerfile`; drop the CPU-torch index step.

Exit test:
- [x] `pytest tests` passes, including a new golden-vector test.
- [x] Detector scores match the old torch model within 1e-5 on the replay sample.
- [x] `python run.py demo` prints `DEMO PASSED` against the Docker stack and testnet.
- [x] On the Uno Q: RSS 470 MB -> 94 MB, venv 936 MB -> 130 MB, idle CPU ~2% of a core.
- [ ] Agent image under ~200 MB: now 360 MB (was 1.6 GB). The rest is python:3.12-slim, stellar-sdk, scapy, iptables/nftables; shrinks further in Phase 2 (drop scapy) and Phase 3 (Rust).
- [x] Re-run the Docker multi-device firewall test and the Uno Q cross-device test.

## Phase 2: fix the Python hot paths

Goal: capture and firewall work at server scale before we port anything.

**Status: done (2026-11-22). Built, measured on the Uno Q, and the 1-hour soak passed.**

- [x] Replace Scapy sniffing with a raw `AF_PACKET` socket and `struct` parsing (`cloudboot/sensor.py: parse_frame`, stdlib only).
      Scapy is now only a fallback on non-Linux platforms (`requirements.txt` marks it `sys_platform != "linux"`). Frames are truncated
      to 160 bytes, VLAN tags handled, non-first fragments and non-TCP/UDP skipped. Loopback duplicates (sent + received copy) are dropped.
- [x] Bound the capture queue (`CAPTURE_MAX_PENDING`, default 5000); overflow is dropped and counted (`flows_dropped`).
- [x] Cap the flow table (`CAPTURE_MAX_FLOWS`, default 50,000; overflow counted as `flows_rejected`) and make per-flow memory O(1):
      the flow meter now keeps running statistics instead of per-packet lists. `tests/test_capture.py` proves it gives the same features
      as the original list-based meter (kept as `tests/ref_flowmeter.py`) on 4,000 random packets.
- [x] Batch firewall adds: Linux nftables uses one table `cloudily` with one interval set, adding N addresses is a single `nft -f -`
      transaction (O(1) lookup); iptables fallback uses one `iptables-restore --noflush`. Revoke deletes the set element; `clear_all_rules`
      is one `flush set`. Blocked addresses are now elements of `ip cloudily blocklist`, not individual rules in `ip filter`.
- [x] Fix the self-traffic noise: flows from allowlisted sources (this machine, the LAN, public resolvers, so also the agent's own backend
      traffic) are skipped before scoring, counted in `stats.ignored`.
- [x] Batch scoring: the capture loop drains up to 256 finished flows and scores them in one forward pass instead of one thread hop and
      one forward pass per flow (the old limit was ~350 flows/s even with a fast parser).
- [x] "Blank mode in dry-run" was not a bug: `status_dict` always reports the mode. It showed `None` only when polled before the first
      telemetry post. Removed from the known issues.
- [x] Capture counters in telemetry: `status.capture` = packets, kernel_drops, flows_dropped, flows_rejected, active_flows, pending_flows
      (counts only; `capture` added to the backend's `STATUS_KEYS`).
- [ ] Wire the batch API into the agent's bulk paths. The agent still adds one address per call (about 50 ms each on the Uno Q, mostly
      process start-up), which is fine per attack; only a large replay of chain threats at start-up would benefit from batching.

Exit test (Uno Q, Debian 13 aarch64, 4 cores):
- [x] Live capture, same flood as the first stress run (UDP from this PC): agent CPU at 500 pkt/s went from 107% of a core (saturated)
      to 11%; 5,000 pkt/s: 67%; 10,000 pkt/s: 51% with no drops; at 19,700 pkt/s offered it saw 16,600/s, 93% of a core, and the kernel
      reported its drops honestly (25,255 `kernel_drops`). RAM stayed 96 to 112 MB.
- [x] Scoring path (flows from a source the allowlist does not know, generated on the board): keeps up to ~1,500 flows/s (6,000 pkt/s)
      with no queue overflow, 94% of one core, RAM 96 to 108 MB; a backlog starts to build near 1,000 flows/s. Before: ~57 flows/s.
      The agent uses one core (Python GIL); more would need processes or the Rust port.
- [x] Adding 2,000 blocklist entries: 353 ms in one call (was ~90 s); clear 2,000 in 54 ms; single add ~50 ms; revoke ~68 ms.
- [x] Block TTL expiry on a real kernel: blocked 2 s after the attack, removed by the agent 65 s later with a 60 s TTL.
- [x] Real traffic, both backends in Linux containers: reachable, blocked (timeout), reachable again after revoke.
- [x] Federated test with containers and the Uno Q passes with the new firewall layout.
- [x] 1-hour soak at 300 flows/s on the Uno Q: RSS flat, no growth in threads or file descriptors, no drops, no crashes (results below).

Soak results (60 one-minute samples, Python agent on the Uno Q, flows generated on the board from an address the allowlist does not know, enforcement and sharing paused):

| Measure | Result |
|---|---|
| Agent RAM (RSS) | 96 MB in every sample (93 MB in the first) |
| Threads / open file descriptors | 11 / 16, constant |
| Agent CPU | 53-55% of one core, average 54% |
| Flows scored | 1,038,255 in the hour (about 288/s average, ~300/s offered) |
| Dropped flows / kernel packet drops | 0 / 0 |
| Finished-flow queue backlog | at most 328 flows, back to 0 within a second |
| Active flows tracked | 899 to 1,233 |
| Board temperature | 36-38 C |
| Free system memory | 2,949 MB at the start, 2,922 MB at the end (about 27 MB of page cache; RSS did not move) |
| Crashes | none; the load was stopped, the aliases removed and enforcement and sharing restored by the script |

These are the numbers the Rust agent has to beat in the Phase 3 stress test (same scripts: `soak.py`, `stress_scoring.py`, `flood.py`, `loadgen.py`).

Scripts: `tests/live/capture_live_check.py` (raw-socket capture on a real kernel), `tests/live/bench_firewall_rules.py` (rule-add speed).

## Phase 3: port the agent to Rust

Goal: one static binary, tens of MB of RAM, no Python on customer servers. This is the agent as it is today (capture, flow meter, model,
firewall, chain, API, federated learning). The protection features come after, in Phase 4, written once in Rust.

**Status (2026-11-22): the whole agent is ported, tested and stress-tested against the Python agent.** Open: proving the installer end to end, a release signing key, the board cross-device test, an Uno Q cross-device federated test with the Rust agent, and regenerating the golden data if Phase 0 changes the model or features.
It was started before Phase 0 on request; the golden fixtures (`python ai/make_golden_rust.py`, `ai/make_golden_chain.py`, `ai/make_golden_commands.py`) show exactly what to
update if the model or features change. Branch `rust-agent`, code in `agent-rs/`. The Python agent stays the reference and gets bug fixes only.

Ported (every piece has tests; 41 Rust tests, plus live checks in containers and on the board):
- [x] model (CBM1 parse and serialise, forward, backward, Adam, fit, FedAvg with the weight cap), detector, flow meter, packet parser: `model.rs`, `detector.rs`,
      `flowmeter.rs`, `capture.rs`. Output matches Python (golden vectors).
- [x] Linux live capture (`sensor.rs`): raw `AF_PACKET`, one capture thread owns the flow meter, flows collected every 200 ms into a bounded queue (20,000), drops counted,
      kernel drop counter, loopback duplicates skipped.
- [x] allowlist and decision logic (`allowlist.rs`, `engine.rs`).
- [x] firewall (`defense.rs`): one nftables set per batch, iptables-restore fallback, revoke, flush, dry-run, mitigation log. Real-traffic proof:
      `tests/live/firewall_real_traffic.sh`. Linux only; Windows (netsh) and macOS (pf) stay in the Python agent until a customer needs them.
- [x] backend client (`backend.rs`): enroll, config and signed commands (Python-exact canonical JSON, verified against the pinned platform key), telemetry (counts only),
      signing and artifact calls, host-pinned hash-checked fetch. `reqwest` with a pure-Rust TLS provider (no C compiler needed to cross-build). Opens no listening socket (checked).
- [x] chain client (`stellar.rs`): Soroban transactions with `stellar-xdr`, simulate, assemble, sign through the backend, submit; reproduces the Python SDK byte for byte
      (`tests/golden/rust/chain.json`, real testnet simulations).
- [x] learning (`learn.rs`, `agent.rs`): fine-tune guard (recall gain, anchor families, false-positive cap), peer learning with trust scores, model submit once per round,
      admin-signed global-model sync.
- [x] the agent (`agent.rs`): sensor, reaper, config and commands, telemetry, chain subscriber and publish-retry threads; same on-disk files as the Python agent.
- [x] static musl builds from Windows with no C toolchain: **2.84 MB (aarch64), 3.43 MB (x86_64)** for the whole agent (the Python agent image is 329 MB).
- [x] On start, reconcile with leftover kernel state: addresses a previous run left in OUR nftables set (crash, SIGKILL) are adopted and get a fresh TTL, so they expire
      (iptables rules are never adopted: they cannot be told apart from the administrator's). Also `cloudily-agent firewall reconcile`. Proven on a real kernel with a
      real SIGKILL: `tests/live/firewall_crash_recovery.sh` (blocked, agent killed, still blocked, reconcile, reachable). Revoke now removes a kernel entry even if enforcement was switched off since.
- [x] **The shipped model files are embedded in the binary** (`assets.rs`, `include_bytes!`: model, metadata, replay flows, ~0.7 MB), so the agent is ONE file with no companion files.
      Precedence: the `model.bin` the agent has learned or synced in its home, then files in `CLOUDBOOT_MODELS` (an explicit setting only), then the embedded defaults.
      Release binaries: 3.73 MB (aarch64), 4.34 MB (x86_64). Tested: the embedded model is byte-identical to `models/cloudboot.bin` and scores like Python.
- [ ] **Packaging (primary): the static binary on the host.** Written and unit-tested, NOT yet proven end to end:
      `packaging/install.sh` (architecture detection, checksum check, sanity run of the new binary, dedicated `cloudily` user, enrollment, systemd unit, rollback to the previous
      binary if the new one does not stay up, `--uninstall [--purge]`), `packaging/cloudily-agent.service` (unprivileged user with only CAP_NET_RAW and CAP_NET_ADMIN, read-only
      filesystem except its data directory, 256 MB cap), `packaging/build_release.py` (both architectures plus SHA256SUMS), and the backend serves `/install.sh` and `/dl/<file>`
      (fixed file list; a test checks the unit inside the script is the one in `packaging/`). The agent runs `nft` without sudo when `CLOUDILY_NO_SUDO` is set.
      Proven in a clean Debian container against the real backend (`tests/live/install_e2e.py`: install + enroll, tampered binary refused with nothing installed, uninstall). That run found two bugs, both fixed: the backend's placeholder substitution rewrote the installer's own template guard, and `SHA256SUMS` was written with Windows line endings.
      Proven on the Uno Q under real systemd (installer run over the LAN): the unit runs as uid 999 with only CAP_NET_RAW and CAP_NET_ADMIN (CapEff 0x3000), 11 MB RAM, no listening ports, captures packets, and with enforcement on it created the nftables set and drop rule itself (no sudo) and blocked a simulated attacker in the real kernel; unblock removed it.
      The release signing key is deferred to final production deployment (Phase 5): the script already verifies a signature when `CLOUDILY_SIGNING_PUBKEY` is set, so adding the key later needs no code change;
      until then the checksum only proves the download is intact, not who made it. Releasing is done by the maintainer, so the release tooling stays Python; clients need only `curl` and `sh`.
- [x] **Cross-device federation proven** (`tests/live/board/cross_device.py`): a Rust agent on the PC detects a simulated attack and publishes it to Stellar testnet; the Uno Q (installed with the installer, running under systemd, enforcement on) learns it from the chain and has the address in its real kernel blocklist 17 seconds later.
      Found on the way and fixed: on real traffic the board flagged `0.0.0.0` (DHCP discovery) as an attack and published it to the shared chain, which costs fees and would make peers block a meaningless address. The allowlist now also covers `0.0.0.0/8` and multicast/broadcast space (`224.0.0.0/3`), in both the Rust and Python agents.
- [ ] Packaging (optional, low priority): a container image (the binary on `scratch` or distroless) for customers that run host agents as a Kubernetes DaemonSet. It needs host networking and
      `NET_ADMIN` / `NET_RAW`, so it is not the natural way to run a host firewall agent; build it only when a customer asks.

Exit tests:
- [x] Golden vectors and Rust equivalents of the Python tests pass (41).
- [x] Four Rust agents in Linux containers against the real backend and Stellar testnet (`tests/live/rust_multi_device.py`): enroll, publish for ~0.034 XLM, peers learn and block
      in their kernel, the dry-run control does not, no listening socket, fine-tune (WebDDoS recall 43% to 71%) and the model is submitted on-chain.
- [x] Python and Rust interoperate in one federated round: Rust agents sync the Python-produced global model, and the Python aggregator accepts, averages and commits a model
      the Rust agent signed and submitted.
- [ ] Uno Q cross-device federated test with the Rust agent (a PC node reports, the board learns and blocks via the chain).
- [x] Stress test, full agents, same load and same measurements (`tests/live/board/compare_agents.py`), results below.
- [x] 60-minute soak of the Rust agent at 300 flows/s on the Uno Q: passed (results below). The Python agent's soak (Phase 2) is the comparison.

### Stress test: full Python agent vs full Rust agent on the Uno Q (4 cores, 3.6 GB), 2026-11-22

Flows are generated on the board by a Rust generator (4 packets per flow, rotating over 8 source addresses), live capture, inert (no firewall rules, nothing published).
Idle: **Python 92 to 97 MB, 11 threads; Rust 6 to 11 MB, 10 threads.**

Scoring ramp (offered flows/s -> flows scored per second, agent CPU as % of one core, RAM):

| Offered | Python agent | Rust agent |
|---|---|---|
| 1,000 | 1,009 scored, 84%, 102 MB | 923, 29%, 13 MB |
| 3,000 | 1,750, 101% (saturated), 111 MB, 1.07 M packets dropped by the kernel | 2,913, 57%, 25 MB, no drops |
| 6,000 | 1,609, 102%, 127 MB, 5,058 flows and 4.4 M packets dropped | 5,531, 71%, 38 MB, no drops |
| 10,000 | 1,457, 101%, 130 MB, 28,954 flows and 10.3 M packets dropped | **8,633, 105%, 62 MB, 0 flows dropped** (8,484 packets) |
| 15,000 | 1,308, 94%, 131 MB, 49,790 flows and 19.7 M packets dropped | **10,398 (peak)**, 138%, 63 MB, 1.9 M packets dropped |
| 20,000 | 808, 84%, 131 MB, 111,197 flows and 32.2 M packets dropped | 7,300, 100%, 63 MB (the board is out of CPU, see below) |

The Python agent peaks at about 1,750 flows/s on its one core and gets WORSE under more load (drops pile up, throughput falls to 808). The Rust agent keeps up with the full
10,000 offered flows/s with no dropped flows, peaks at about 10,400, uses a fifth to a third of the CPU at equal load and 1/8 to 1/4 of the RAM, and is roughly **6 times faster at its peak**.

Packet flood from this PC over the network (capture cost only: LAN sources are allowlisted and not scored by either agent):

| Offered | Python agent | Rust agent |
|---|---|---|
| 5,000 pkt/s | saw 4,959/s, 63%, 125 MB | saw 4,879/s, **6%**, 22 MB |
| 10,000 | 9,856/s, 74% | 8,832/s, **10%** |
| 20,000 | 19,184/s, 92% | 19,710/s, **12%**, 0 kernel drops |
| 30,000 | 20,873/s, 99%, kernel drops start | 29,234/s, **12%**, 0 kernel drops |

Read with care:
1. **The generator shares the board's 4 cores.** Above about 15,000 flows/s it takes about three of them, so the Rust 20,000 row measures the board running out of CPU, not the agent. A second machine as the
   generator would be needed to find the true ceiling.
2. **Distinct-flow merging.** A reused source port merges into a flow still being tracked, so scored/s trails offered flows/s by 10 to 15% for both agents at 1,000 to 10,000 flows/s. The first
   version of the generator used one source address (~28,000 ports), which capped distinct flows at a few thousand per second whatever the agent could do; that is why it now rotates over 8 addresses.
3. **A design limit found and fixed in Rust by this test:** the first Rust run plateaued at ~5,100 flows/s because finished flows were collected once a second into a 5,000-entry queue, so every
   burst above 5,000 overflowed. Collecting every 200 ms with a 20,000 queue removed the plateau (the Python agent has the same structure but its consumer is far slower, so it was not the limit there).
4. **Two earlier runs were discarded** because of bugs in the test driver (a race that let the test addresses into the agent's start-up allowlist; a generator with too few addresses). The driver now
   waits until the agent process is 15 s old and its reported uptime matches, warms up for 30 s, and flags any stage that scored nothing.
5. Throughput is read from the agent's own telemetry (updated every 2 s), CPU and RAM from the board's process table: expect about 5% noise per number.
6. The board rebooted once on its own while idle (no panic, out-of-memory or thermal event in its log; most likely power). Its Wi-Fi is also unreliable (30% ping loss at times), so the scripts retry.

Rust soak (60 one-minute samples, same load, flow generator and inert settings as the Python soak in Phase 2):

| Measure | Python agent | Rust agent |
|---|---|---|
| RAM (RSS) | 96 MB | **14 to 15 MB** |
| CPU | 53 to 55% of a core (average 54%) | **10 to 11%** (average 11%) |
| Threads / open file descriptors | 11 / 16 | 10 / 11 to 12, constant |
| Flows scored in the hour | 1,038,255 | 1,080,243 |
| Dropped flows / kernel packet drops | 0 / 0 | 0 / 0 |
| Largest queue backlog | 328 | 62 |
| Board temperature | 36 to 38 C | 41 to 42 C |
| Crashes or board resets | none | none (an earlier attempt was killed by an unexplained reset of the board itself) |

## Order of work (decided 2026-11-23): Phases 4 and 5 first, all tested locally, THEN the VPS

The model work in Phase 0 resumes after deployment, when the VPS has collected benign traffic (model and rules are separate files and layers, so this is cheap: see "Why this order is safe" below).
Deployment gate: every box in Phases 4 and 5 below passes locally (Docker production stack, Uno Q, test containers) before the platform goes on the VPS.

Design decisions taken (2026-11-23):
- **Human in the loop, three modes per node:** `off` (detect and log only), `approve` (the agent proposes; nothing is enforced until a person approves in the dashboard), `auto` (enforces at once; every rule is listed and can be edited, disabled, enabled or revoked).
  Plus a **kill switch** (per tenant, one click): all enforcement off and all rules removed from the kernel. Plus **tenant allowlists** (addresses never blocked; the platform's own address and the agent's own addresses are always protected, so a rule can never cut the agent off from its controller or lock the administrator out).
- **Rules are data, not code:** a rule has an id, kind (`block` an address, `ratelimit` a traffic class), params, source (model, rate limit, log rule, peer report, manual), state (`pending`, `active`, `disabled`, `revoked`, `expired`, `rejected`), reason, expiry. The backend holds the rule list per node (visible only to that tenant, kept only
  while the rule lives plus a short retention; this is operational state, separate from the opt-in event history). The desired rule set reaches the node in `/v1/config` as a **signed, numbered** document (platform key, sequence number against replay); the node reconciles the kernel to it.
- **Authentication:** single user per tenant, hardened (Privy login, session expiry, rate limits on public and login routes, enrollment-token abuse limits, strict CORS and production refusals, audit of every control action). Roles, invites and MFA step-up come later (not in this gate).
- **Updates:** releases signed with an ed25519 release key (private key offline, public key built into the agent and the installer). The agent verifies the manifest signature, then the binary hash, before swapping; keeps the previous binary; rolls back if the new one does not stay healthy.
  Per-node update policy set in the dashboard: `auto` on a channel (stable or beta), `manual` (the dashboard shows "update available", an administrator sends a signed update command), or `pinned` to a version. Staged rollout by percentage of nodes, and a halt button.
- **Python agent:** stays the reference for the old behaviour and the demo; it ignores the new config fields. The new features exist only in the Rust agent.

Why this order is safe: the model is one swappable file in a fixed format (the retrain kept the format and input size), and Phase 4 rules do not use it. Two guards: do not tell customers the detector can block until Phase 0's exit test passes (use `auto` for rate limits and log rules, `approve` for model detections), and build the per-source scoring as a rule layer (not new model inputs) so a later retrain cannot break it.

## Phase 4: protection features, built in Rust (nothing in Python)

**4a. Control plane (everything else plugs into it)**
- [x] Backend: `Rule` table, node endpoints (propose a rule, report rule state), user endpoints (list, approve, reject, enable, disable, revoke, edit expiry and params, create manual rules), tenant `kill_switch` and `allowlist`, node `mode` (off / approve / auto), audit entries. Signed numbered rule set inside `/v1/config`.
      Done 2026-11-23 (`backend/rules.py`, 18+ tests): modes off / approve / auto, rule state machine, signed numbered rule set in `/v1/config`, kill switch, allowlist, dashboard `unblock` also revokes the rule, finished rules deleted after 7 days, pending proposals lapse after 24 h, per-node cap of 500 pending.
- [x] Rust agent: `rules` module reconciling the kernel to the signed set (add, remove, enable, disable), proposing in `approve` mode, applying at once and reporting in `auto`, honoring the kill switch and the allowlist, re-applying after a restart (start-up reconciliation already adopts leftovers).
      Done (`rules.rs`, `defense.rs`, `agent.rs`): the signature is checked against the Python backend byte for byte (golden file `tests/golden/rust/ruleset.json`), a replayed older document is refused (sequence persisted across restarts), only blocks the backend knows about are removed when a rule leaves the set, the kill switch clears blocks and rate limits, every automatic block (model and peer) goes through one gate that depends on the mode. Proven on a real kernel: `tests/live/control_plane.py` (20 checks).
- [x] Dashboard: rules page per node (pending approvals first, then active, disabled, history; approve / reject / disable / enable / revoke / edit), mode selector, tenant kill switch, allowlist editor.
      Done (`dashboard/app/rules`, node page, header, settings): Firewall rules page (waiting for approval first, then active, disabled, history; approve / reject / disable / enable / revoke / edit; create by hand with rate-limit templates), pending count badge in the sidebar, three-mode selector on the node page, per-node policy (`block_min_hits`, window) and web-log thresholds, an Emergency stop button on every page with a red banner and Release while it is on, and the allowlist editor in Settings. Driven in a real browser against the real backend: approve and reject land in the API attributed to the user, the emergency stop shows the banner and the backend reports it, release clears it, choosing Auto sets the mode, the allowlist saves.
- [ ] Tests: backend unit tests (permissions, tenant isolation, signing, replay), agent tests (fake runner), real-kernel Docker test, dashboard driven in a browser.

**4b. Layer 4 rate limits** (a rule kind, created from templates in the dashboard, editable)
- [x] nftables `meter`/`limit` per source address: SYN rate, new-connection rate per port, ICMP and UDP rate, concurrent connections (`ct count`); iptables fallback with `hashlimit` / `connlimit`. Rules named, listed and removable one by one.
      Done: SYN rate, new connections, UDP, ICMP, concurrent connections; iptables fallback (`hashlimit`/`connlimit`, forced with `CLOUDILY_FIREWALL=iptables`). Rules are one transaction, loopback and the dashboard allowlist are exempt.
- [x] Docker test: a flooding container is throttled, a normal client is not, on nftables and iptables.
      Done on both backends with real traffic (`tests/live/ratelimit_traffic.py`, identical numbers): SYN flood 398 -> 37 connections in 3 s, UDP flood 3000 -> 51 datagrams, echo flood 300 -> 40 replies, 176 held connections -> 29-31 (limit 30); a normal client is unaffected; the kill switch lifts every limit.
- [ ] macOS `pf` later; Windows documented as unsupported.

**4c. Per-source scoring** (a Phase 0 item, built here as a rule layer)
- [x] The engine keeps a short window per source (flows, flagged flows, distinct ports and destinations, SYN-only share). A block needs N flagged flows or a high combined score within the window, not one flow.
      Done as a rule layer (`engine.rs`): a block needs `block_min_hits` flagged flows (default 3) from one source within `hit_window_sec` (default 60 s); both are dashboard settings. The hit table is bounded (spoofed-source floods cannot grow it). Distinct ports and destinations need the sensor to pass more than the source address: later, if the VPS data shows they are needed.

**4d. Layer 7 detection from logs** (no listening port; outbound-only is preserved)
- [x] Log tailer for nginx and Apache access logs (pluggable: SSH auth, mail, DB logs for brute force); rules as data: SQL injection, XSS, path traversal, scanner paths and agents, honeypot URLs, high 404 ratio, repeated 401/403 on login routes, per-IP request rate. A hit becomes a proposed `block` rule (source `log:<rule>`) in the same pipeline.
      Done (`logwatch.rs`, 6 unit tests): `CLOUDILY_LOGS=/var/log/nginx/access.log,...`; rules scanner-ua, injection, scanner (probe paths), bruteforce, probing (400/404), flood; thresholds are dashboard settings (`l7`); history is not judged, rotation and truncation are followed; IPv4 sources only. L7 hits are local blocks through the same gate; they are NOT published to the chain (no flow features to attach). Behind a CDN the proxy ranges must be on the allowlist (or the web server must log the real IP).
- [x] Docker test: an nginx container plus an attacker container sending injections, scans and a login brute force.
      Done (`tests/live/l7_logs.py`): a real nginx inside the agent's network namespace; five attackers (SQL injection and traversal, probe-path scanner, login brute force, 404 probing, scanner User-Agent) each end in a kernel block and a dashboard rule with source `log:<rule>`; a normal user with 404s and a wrong password is not blocked; in approve mode the proposal waits and approving blocks. The test network must be a public range because private ranges are on the built-in allowlist.

Later, optional: nginx include file generated by the agent (blocklist, `limit_req` zones, bot `map`) with `nginx -t` validation; opt-in loopback reverse proxy.

Exit test (local, before the VPS):
- [x] The Phase 3 exit tests still pass; rate-limit, log-detection and control-plane tests pass; an emergency drill works end to end (`tests/live/board/emergency_drill.py`, 2026-11-23: one kill-switch click emptied the Uno Q under systemd in 9.8 s and a container in 2.8 s, both kept reporting and showed the kill state, release restored every rule in 8.6 s and 1.3 s; the board's delay is its 10 s config poll): the kill switch in the dashboard removes every rule on the board and in a container within one config poll, and the node keeps reporting.

## Re-scope (2026-11-24): no customers soon, but the VPS comes first

Before the VPS (a public machine on the internet, no customers yet): finish the update system's clean rerun; public-facing hardening (rate limits, request limits, strict CORS, security headers); real Privy login on the production-mode stack; the production stack run locally once; back up the release key.
Deferred until customers are near (kept in Phase 5 below, not forgotten): `report_batch` and the publishing cap, the fleet-scale load test, the Privy wallet authorization key, the mainnet readiness review, replacing the alpha TLS crypto crate, roles/invites/MFA.

## Phase 5: production readiness (all tested locally, then deployed)

**5a. Authentication hardening (before any public deployment)**
- [ ] Real Privy login tested on the local production-mode stack; DEV_AUTH impossible in production (already refused at start-up; add a test).
- [x] Rate limits: login, `/v1/enroll` (token brute force), the signing endpoints, all public routes; request body size limits; strict CORS; security headers on the dashboard; session expiry honored (token `exp`, refresh through Privy).
      Done (`backend/limits.py`, 5 tests): enrollment 10/min per address, installer and downloads and maintainer routes per address, authenticated traffic per CREDENTIAL (a datacenter behind one NAT address does not throttle itself), 30 failed logins from one address lock it out for a minute, 6 MB body cap, security headers (also on the dashboard), production refuses http or localhost origins and a missing `TRUST_PROXY`. Client address: `TRUST_PROXY=1` (last X-Forwarded-For) or `cloudflare` (CF-Connecting-IP).
- [ ] Privy wallet **authorization key** (wallets owned by a key only our backend holds; Privy policy rules cannot inspect Stellar transactions, to be confirmed against our Privy app). Our signing policy stays the enforced layer.
- [ ] Audit log covers every control action (rules, modes, kill switch, allowlist, updates, tokens).

**5b. Update system and release signing**
- [x] Generate the release key (private key offline, never in the repo); public key embedded in the agent and `install.sh`; `build_release.py` produces a signed manifest (version, channel, per-architecture hashes and sizes).
      Done 2026-11-24: ed25519 key; the private half is at `~/.cloudily/release-key.pem` (outside the repo, BACK IT UP offline), the public half is `packaging/release-pubkey.hex` (compiled into the agent) and is embedded as PEM in the served installer. `install.sh` verifies the signature by default (`--no-verify-signature` only for hosts without OpenSSL 3).
- [x] Backend: release records, channels, rollout percentage (node id hash), halt; `/v1/releases/latest`; admin publish endpoint behind an admin token. Dashboard: release page and per-node update policy (auto / manual / pinned), "update available", "update now".
      Done (`backend/releases.py`): the backend verifies the manifest signature on upload and refuses anything unsigned, versions and their files are immutable, rollout by node bucket (a new release at 5% does not hide the previous one from the rest), halt, channels stable/beta, an `update` command, maintainer-only publishing (`RELEASE_ADMIN_TOKEN`), 12 tests. The dashboard shows the version, `update available`, the per-node policy (manual / automatic / pinned), channel and Update now.
- [x] Agent: the updater verifies signature and hash, refuses downgrades, stages the file; systemd applies it with a privileged `ExecStartPre`, keeps `.prev`, rolls back if the new version is not healthy after N restarts; version and update state reported in telemetry.
      Done (`updater.rs`, `packaging/apply-update.sh`, unit with `ExecStartPre=+`): the unprivileged agent only stages; a root step installs after the INSTALLED binary verifies signature, hash, architecture and that the version is newer; a release stays on trial until it has run 90 s; 3 failed starts roll it back and record it as bad (never retried on that node).
- [x] Tests: tampered binary, wrong signature, downgrade, halted release, rollback after a crashing release (container and Uno Q under systemd).
      Done: `tests/live/apply_update.py` (real binaries and signatures in clean containers: install, trial, rollback, and 7 refusals) and `tests/live/board/self_update.py` on the Uno Q under real systemd, clean run: installer checks the signature; manual mode and 0% rollout do nothing; 100% rollout in automatic mode installs 0.1.1 in 9 s; trial confirmed; a corrupted download refused; the crashing 0.1.2 installed, failed, rolled back to 0.1.1 and refused a second time. Found by the live runs and fixed: the offer ignored older releases that cover the node; the backend image lacked the release key.

**5c. Publishing economics:** `report_batch` contract function plus a per-node cap on IPs published per hour (highest severity first); contract redeploy on testnet; batched publish queue in the agent.

**5d. Scale and security tests:** load test the backend with thousands of simulated nodes (polling, telemetry, rule sync); security tests (signed commands and rule sets, model-update verification, artifact URI checks, enrollment abuse, tenant isolation, API rate limits).

**5e. Mainnet readiness review and the TLS crypto provider** (`rustls-rustcrypto` is alpha and unaudited: swap or review before production). Not blocking the testnet VPS.

Exit test: the whole stack runs locally in production mode (Postgres, HTTPS-ready compose, DEV_AUTH off, real Privy login), the board and containers enroll from `/install.sh`, an update rolls out in stages and rolls back on a bad release, the kill switch works, and the load and security tests pass.

## The VPS (facts found 2026-11-24, read-only)

`node.animebinge.xyz` (152.67.7.144): Oracle Cloud ARM (aarch64), 4 cores, 23 GB RAM (16 GB free), 123 GB free, Ubuntu 22.04, Docker 29 and Compose 5, passwordless sudo, UFW off. It is SHARED: about 20 containers (Pterodactyl/Wings, CTFd, Ghost, others), host nginx with Let's Encrypt on 80/443, MariaDB, Redis, Tailscale. Our ports 9000, 3002 and 5432 are free.
Decisions: everything on this VPS (dashboard included); the way in is a **Cloudflare Tunnel** (nginx owns 80/443; no certbot). The host ALREADY runs cloudflared as systemd services (`cloudflared.service` as root, `vaani-cloudflared.service`, plus two containers), so we reuse it: add public hostnames `api.cloudily.xyz -> http://localhost:9000` and `app.cloudily.xyz -> http://localhost:3002` to an existing tunnel, and our compose publishes those two ports on 127.0.0.1 only (a cloudflared container of our own is an optional profile, `tunnel`); images build natively for arm64; compose project `cloudily` with memory caps; the aggregator is a profile and stays off (it needs the contract admin key, which is not needed to start collecting data); the agent runs in `off` mode only, capturing the main interface, because other people's services run here. Access from `vps details.md` (git-ignored); `python scripts/vps_deploy.py status|deploy|logs|exec`. Note for the host owner: `/usr` there is owned by the `ubuntu` user and group-writable.

## Deployment to the VPS

**Platform live 2026-11-24:** `https://api.cloudily.xyz` and `https://app.cloudily.xyz` through the host's existing cloudflared (hostnames added to its tunnel, ports published on 127.0.0.1 only). Compose project `cloudily` on the VPS: backend, dashboard, Postgres (about 190 MB RAM in total, 768 MB caps), production mode, DEV_AUTH impossible, rate limits on with `TRUST_PROXY=cloudflare`, signed releases served at `/dl`, the installer embeds the release key. Verified from the internet: health 200, dashboard 200, installer carries the key, the signed checksums download. The platform key's Stellar testnet account was funded (the chain mirror needs it to exist). Two deploy bugs found and fixed on the way: a newer Compose on the VPS checks the required variables of every service even when its profile is off (cloudflared, aggregator).
**Privy login on the live dashboard works** (2026-11-24). **The VPS itself is enrolled as the node `vps-collector`** through the real installer (checksum and signature verified, 0.1.0 aarch64, 13 MB RAM, 0.2% CPU, no listening sockets), in `off` mode, capturing only `enp0s3`, and a hardened flow recorder service (`packaging/collector/`) writes one-hour files of source address, score and the 45 features, compressed, capped at 4 GB, to `/var/lib/cloudily/dumps` (owner cloudily, 0750). `python scripts/vps_deploy.py data` shows how much there is. Found and fixed on the way: the installer's umask leaked into `/usr/local/lib/cloudily` (root-only), and a service's `ReadWritePaths` folder must exist before its sandbox is set up. Collection started 2026-11-24; the old shipped model already raises false alerts on ordinary public addresses there (off mode: logged only).

- [x] DNS (tunnel hostnames), Privy allowed origin, production env file and secrets, `docker compose up`.
- [x] Install the agent on the VPS in `off` mode (detect and log, sharing off), with `sniff --dump` beside it for training data, size-capped.
- [ ] Phase 0 resumes with that data (validate the retrain, tune, XGBoost comparison, telemetry metrics, exit checks).

## Housekeeping

- [x] Commit the working tree in logical pieces (done: eight commits on `platform-v1`, then the Rust port on `rust-agent`).
- [ ] Push `rust-agent` to GitHub (local only so far).
- [ ] Update `STATUS.md` when each phase closes.
- [x] Cleaned up (2026-11-23): stray `package.json`, `architecture_*.png` and `PROJECT_PLAN.md` moved out of the repo (to `../cloudboot-archive`), old `models/updates/*.pt` removed, `.serena/` ignored, `STATUS.md` and the README updated.
- [x] Stress and multi-device scripts are in `tests/live/board/` (see its README), with the board address and credentials read from the
      environment, never in the repo.

## How we test (same harness at every phase)

1. `pytest tests`
2. `python run.py demo` against the Docker stack and Stellar testnet
3. Docker multi-device test (4 containers, enforce on three, dry-run control) with real iptables and nftables
4. Uno Q cross-device test (PC agent reports, board learns and blocks via the chain)
5. Uno Q stress test: detector and rule-scale bench, then the live-capture flood ramp (500 to 20,000 pkt/s), then soak
